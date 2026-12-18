// Package tlsrpt builds and delivers SMTP TLS Reporting reports (RFC 8460).
//
// A sending server that delivers with TLS counts, per recipient domain and
// UTC day, the sessions whose TLS worked under the domain's policy and the
// ones that failed, and why. Once a day it sends each domain that publishes
// a _smtp._tls TXT record one gzipped JSON report, by mail or HTTPS POST to
// the addresses in that record.
package tlsrpt

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/safenet"
)

// Policy types (RFC 8460 section 4.4).
const (
	PolicyTLSA = "tlsa"
	PolicySTS  = "sts"
	PolicyNone = "no-policy-found"
)

// Result types (RFC 8460 section 4.3).
const (
	StartTLSNotSupported    = "starttls-not-supported"
	CertificateHostMismatch = "certificate-host-mismatch"
	CertificateExpired      = "certificate-expired"
	CertificateNotTrusted   = "certificate-not-trusted"
	ValidationFailure       = "validation-failure"
	TLSAInvalid             = "tlsa-invalid"
	STSPolicyFetchError     = "sts-policy-fetch-error"
)

// Policy is the policy a session was checked against.
type Policy struct {
	Type    string   // PolicyTLSA, PolicySTS or PolicyNone
	Domain  string   // the recipient domain the policy is for
	Strings []string // the TLSA records, or the MTA-STS policy lines
	MXHost  []string // the mx patterns of an MTA-STS policy
}

// Session is one connection to a receiving MX: Result is empty when TLS
// was set up and checked as the policy asks, and a result type otherwise.
type Session struct {
	Policy Policy
	MX     string // the receiving MX host name
	Result string
	Detail string // failure-reason-code, optional free text
}

// Count is one line of the daily tally: sessions with the same policy, MX
// and result.
type Count struct {
	Session
	N int64
}

type reportJSON struct {
	Org       string       `json:"organization-name"`
	DateRange dateRange    `json:"date-range"`
	Contact   string       `json:"contact-info"`
	ReportID  string       `json:"report-id"`
	Policies  []policyJSON `json:"policies"`
}

type dateRange struct {
	Start string `json:"start-datetime"`
	End   string `json:"end-datetime"`
}

type policyJSON struct {
	Policy  policyDesc    `json:"policy"`
	Summary summary       `json:"summary"`
	Details []failureJSON `json:"failure-details,omitempty"`
}

type policyDesc struct {
	Type    string   `json:"policy-type"`
	Strings []string `json:"policy-string,omitempty"`
	Domain  string   `json:"policy-domain"`
	MXHost  []string `json:"mx-host,omitempty"`
}

type summary struct {
	OK   int64 `json:"total-successful-session-count"`
	Fail int64 `json:"total-failure-session-count"`
}

type failureJSON struct {
	Result string `json:"result-type"`
	MX     string `json:"receiving-mx-hostname,omitempty"`
	N      int64  `json:"failed-session-count"`
	Info   string `json:"failure-reason-code,omitempty"`
}

// Report is one day's report for one recipient domain.
type Report struct {
	Domain           string // the recipient domain the report is for
	Org, Contact, ID string
	Start, End       time.Time
	Counts           []Count
}

// JSON is the report as RFC 8460 section 4.4 lays it out. Counts with the
// same policy are grouped under it, failures by result type and MX host.
func (r Report) JSON() ([]byte, error) {
	type group struct {
		desc  policyDesc
		sum   summary
		fails map[[3]string]int64
	}
	groups := map[string]*group{}
	var order []string
	for _, c := range r.Counts {
		d := policyDesc{Type: c.Policy.Type, Strings: c.Policy.Strings, Domain: c.Policy.Domain, MXHost: c.Policy.MXHost}
		k, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		g, ok := groups[string(k)]
		if !ok {
			g = &group{desc: d, fails: map[[3]string]int64{}}
			groups[string(k)] = g
			order = append(order, string(k))
		}
		if c.Result == "" {
			g.sum.OK += c.N
			continue
		}
		g.sum.Fail += c.N
		g.fails[[3]string{c.Result, c.MX, c.Detail}] += c.N
	}
	sort.Strings(order)
	out := reportJSON{
		Org: r.Org, Contact: r.Contact, ReportID: r.ID,
		DateRange: dateRange{r.Start.UTC().Format(time.RFC3339), r.End.UTC().Format(time.RFC3339)},
		Policies:  []policyJSON{},
	}
	for _, k := range order {
		g := groups[k]
		p := policyJSON{Policy: g.desc, Summary: g.sum}
		for f, n := range g.fails {
			p.Details = append(p.Details, failureJSON{Result: f[0], MX: f[1], Info: f[2], N: n})
		}
		sort.Slice(p.Details, func(i, j int) bool {
			a, b := p.Details[i], p.Details[j]
			if a.Result != b.Result {
				return a.Result < b.Result
			}
			return a.MX < b.MX
		})
		out.Policies = append(out.Policies, p)
	}
	return json.Marshal(out)
}

// Gzip compresses a report, as RFC 8460 section 5.2 asks for both mail
// and HTTPS.
func Gzip(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

// FileName is the report's file name (RFC 8460 section 5.1):
// sender!policy-domain!begin!end!unique-id.json.gz, times in Unix seconds.
func FileName(sender, policyDomain string, start, end time.Time, unique string) string {
	n := sender + "!" + policyDomain + "!" + strconv.FormatInt(start.Unix(), 10) + "!" + strconv.FormatInt(end.Unix(), 10)
	if unique != "" {
		n += "!" + unique
	}
	return n + ".json.gz"
}

// ErrNoRecord means the domain publishes no usable TLSRPT record, so it
// gets no report.
var ErrNoRecord = errors.New("tlsrpt: no single v=TLSRPTv1 record")

// ParseRecord reads the TXT strings at _smtp._tls.DOMAIN and returns the
// rua addresses. Records that don't start with v=TLSRPTv1 and a ";" are
// dropped, and anything but exactly one left means no reporting (RFC 8460
// section 3). The ABNF there allows blanks around the ";" (field-delim =
// *WSP ";" *WSP). Only mailto: and https: addresses are kept.
func ParseRecord(txts []string) ([]*url.URL, error) {
	var recs []string
	for _, t := range txts {
		rest, ok := strings.CutPrefix(t, "v=TLSRPTv1")
		if ok && strings.HasPrefix(strings.TrimLeft(rest, " \t"), ";") {
			recs = append(recs, rest)
		}
	}
	if len(recs) != 1 {
		return nil, ErrNoRecord
	}
	var rua string
	for _, f := range strings.Split(recs[0], ";")[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(f), "=")
		if ok && strings.TrimSpace(k) == "rua" {
			rua = strings.TrimSpace(v)
		}
	}
	var out []*url.URL
	for _, a := range strings.Split(rua, ",") {
		u, err := url.Parse(strings.TrimSpace(a))
		if err != nil {
			continue
		}
		switch {
		case u.Scheme == "mailto" && strings.Contains(u.Opaque, "@"):
			out = append(out, u)
		case u.Scheme == "https" && u.Host != "":
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoRecord
	}
	return out, nil
}

// Post sends a gzipped report to an https rua (RFC 8460 section 5.4). Any
// 2xx answer means it was taken. The server's certificate is checked,
// which section 3 allows a sender to skip but does not ask for.
//
// The rua comes from the recipient domain's own DNS, so a nil c uses
// safenet's client, which connects only to public addresses. A redirect is
// never followed, whatever client is given: it could point the report at
// a private address or at plain http. Stalwart's TLS report client does the
// same (Redirects::None, crates/common/src/config/smtp/mod.rs).
func Post(ctx context.Context, c *http.Client, to *url.URL, gz []byte) error {
	if c == nil {
		c = safenet.Client(30 * time.Second)
	} else {
		cc := *c
		cc.CheckRedirect = safenet.NoRedirect
		c = &cc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to.String(), bytes.NewReader(gz))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/tlsrpt+gzip")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("tlsrpt: %s answered %s", to.Host, resp.Status)
	}
	return nil
}

// Mail is a report as a message (RFC 8460 section 5.3): multipart/report
// with report-type tlsrpt, a short text part and the gzipped JSON. The
// TLS-Report-Domain and TLS-Report-Submitter fields must be covered by the
// DKIM signature, which the sender adds.
func Mail(from, to, submitter string, r Report, gz []byte, now time.Time) []byte {
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	boundary := "tlsrpt-" + hex.EncodeToString(rnd[:])
	domain := r.Domain
	name := FileName(submitter, domain, r.Start, r.End, "")
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: <%s>\r\n", from)
	fmt.Fprintf(&b, "To: <%s>\r\n", to)
	fmt.Fprintf(&b, "Date: %s\r\n", now.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s.%s@%s>\r\n", hex.EncodeToString(rnd[:6]), strconv.FormatInt(now.Unix(), 10), submitter)
	fmt.Fprintf(&b, "Subject: Report Domain: %s Submitter: %s Report-ID: <%s>\r\n", domain, submitter, r.ID)
	fmt.Fprintf(&b, "TLS-Report-Domain: %s\r\n", domain)
	fmt.Fprintf(&b, "TLS-Report-Submitter: %s\r\n", submitter)
	// RFC 3834 section 5: an automatic message, so no auto-reply comes back.
	b.WriteString("Auto-Submitted: auto-generated\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/report; report-type=\"tlsrpt\";\r\n boundary=\"%s\"\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\n", boundary)
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	fmt.Fprintf(qp, "This is an aggregate TLS report from %s for %s, covering %s to %s (RFC 8460).\r\n",
		submitter, domain, r.Start.UTC().Format(time.RFC3339), r.End.UTC().Format(time.RFC3339))
	qp.Close()
	fmt.Fprintf(&b, "\r\n--%s\r\n", boundary)
	fmt.Fprintf(&b, "Content-Type: application/tlsrpt+gzip; name=\"%s\"\r\n", name)
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	fmt.Fprintf(&b, "Content-Disposition: attachment; filename=\"%s\"\r\n\r\n", name)
	b.WriteString(base64Lines(gz))
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes()
}

// plainAddress is true for one bare address with a single "@" and nothing
// that could add a header or a second recipient.
func plainAddress(a string) bool {
	if strings.ContainsAny(a, "<>\r\n ,;\"") || strings.Count(a, "@") != 1 {
		return false
	}
	p, err := mail.ParseAddress(a)
	return err == nil && p.Address == a
}

func base64Lines(b []byte) string {
	e := base64.StdEncoding.EncodeToString(b)
	var s strings.Builder
	for len(e) > 76 {
		s.WriteString(e[:76] + "\r\n")
		e = e[76:]
	}
	if e != "" {
		s.WriteString(e + "\r\n")
	}
	return s.String()
}

// Stored is one counted line kept until its day's report goes out.
type Stored struct {
	ID, Day string // Day is YYYY-MM-DD, UTC
	Session
	N int64
}

// Store keeps the daily counts.
type Store interface {
	AddTLSSession(ctx context.Context, day string, s Session) error
	TLSCountsBefore(ctx context.Context, day string) ([]Stored, error)
	DropTLSCounts(ctx context.Context, ids []string) error
}

// GiveUp is how long a day's counts wait for a report that could not be
// delivered or whose record could not be looked up.
const GiveUp = 3 * 24 * time.Hour

const day = "2006-01-02"

// Reporter counts sessions and sends the reports, once per UTC day for
// the day before, as RFC 8460 section 4.1 asks.
type Reporter struct {
	Store Store
	// Org is organization-name, Contact is contact-info and Submitter the
	// domain named in the file name and the TLS-Report-Submitter field.
	Org, Contact, Submitter string
	From                    string // the report mail's From and envelope sender
	LookupTXT               func(ctx context.Context, name string) ([]string, error)
	HTTP                    *http.Client // nil uses a client with a two minute timeout
	// Mail delivers one report message. It must DKIM-sign for the
	// submitter's domain and deliver despite TLS failures (section 3).
	Mail func(ctx context.Context, from, to string, msg []byte) error
	Now  func() time.Time
	Log  func(msg string, args ...any)
}

func (r *Reporter) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Reporter) log(msg string, args ...any) {
	if r.Log != nil {
		r.Log(msg, args...)
	}
}

// Record counts one session under today's UTC date.
func (r *Reporter) Record(s Session) {
	if s.Policy.Domain == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.Store.AddTLSSession(ctx, r.now().Format(day), s); err != nil {
		r.log("a TLS report count could not be saved", "err", err)
	}
}

// SendDue sends the reports for every finished day, one per recipient
// domain. A domain with no single v=TLSRPTv1 record gets none. A report
// that could not be delivered is tried again on the next call, until
// GiveUp has passed since its day ended.
func (r *Reporter) SendDue(ctx context.Context) error {
	now := r.now()
	rows, err := r.Store.TLSCountsBefore(ctx, now.Format(day))
	if err != nil {
		return err
	}
	type key struct{ day, domain string }
	groups := map[key][]Stored{}
	var order []key
	for _, s := range rows {
		k := key{s.Day, strings.ToLower(s.Policy.Domain)}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], s)
	}
	var firstErr error
	for _, k := range order {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		start, err := time.Parse(day, k.day)
		if err != nil {
			continue
		}
		g := groups[k]
		done, err := r.send(ctx, k.domain, start, g)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if !done && now.Sub(start.Add(24*time.Hour)) < GiveUp {
			continue
		}
		ids := make([]string, len(g))
		for i, s := range g {
			ids[i] = s.ID
		}
		if err := r.Store.DropTLSCounts(ctx, ids); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// send delivers one domain's report for the day that starts at start.
// done is true when the report went out or the domain asks for none.
func (r *Reporter) send(ctx context.Context, domain string, start time.Time, g []Stored) (done bool, err error) {
	txts, err := r.LookupTXT(ctx, "_smtp._tls."+domain)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("tlsrpt: looking up the record of %s: %w", domain, err)
	}
	ruas, err := ParseRecord(txts)
	if err != nil {
		return true, nil
	}
	var id [8]byte
	_, _ = rand.Read(id[:])
	rep := Report{
		Domain: domain, Org: r.Org, Contact: r.Contact,
		ID:    strconv.FormatInt(start.Unix(), 10) + "_" + hex.EncodeToString(id[:]),
		Start: start, End: start.Add(24 * time.Hour),
	}
	for _, s := range g {
		rep.Counts = append(rep.Counts, Count{Session: s.Session, N: s.N})
	}
	js, err := rep.JSON()
	if err != nil {
		return false, err
	}
	gz := Gzip(js)
	// As Stalwart does (smtp/src/reporting/tls.rs): HTTPS addresses in
	// order until one takes it, then mail to every mailto address.
	// Section 3 counts the report delivered once any endpoint accepts it.
	hc := r.HTTP
	if hc == nil {
		hc = safenet.Client(2 * time.Minute)
	}
	var lastErr error
	for _, u := range ruas {
		if u.Scheme != "https" {
			continue
		}
		if err := Post(ctx, hc, u, gz); err != nil {
			lastErr = err
			continue
		}
		r.log("TLS report posted", "domain", domain, "day", start.Format(day))
		return true, nil
	}
	for _, u := range ruas {
		if u.Scheme != "mailto" || r.Mail == nil {
			continue
		}
		to, _, _ := strings.Cut(u.Opaque, "?")
		if to, err = url.PathUnescape(to); err != nil || !plainAddress(to) {
			continue
		}
		if err := r.Mail(ctx, r.From, to, Mail(r.From, to, r.Submitter, rep, gz, r.now())); err != nil {
			lastErr = err
			continue
		}
		r.log("TLS report mailed", "domain", domain, "day", start.Format(day))
		done = true
	}
	if done {
		return true, nil
	}
	if lastErr != nil {
		return false, fmt.Errorf("tlsrpt: report to %s not delivered: %w", domain, lastErr)
	}
	return true, nil
}
