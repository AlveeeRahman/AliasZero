// Package mtasts writes and checks MTA-STS (RFC 8461) and SMTP TLS
// reporting (RFC 8460) settings for a mail domain.
//
// MTA-STS tells sending servers that a domain's MX hosts take mail only over
// TLS with a valid certificate, so a machine in the middle can't strip
// STARTTLS and read the mail. The domain publishes a TXT record at
// _mta-sts.DOMAIN and a policy file at
// https://mta-sts.DOMAIN/.well-known/mta-sts.txt. TLS reporting asks senders
// to send a daily report of TLS failures to the address in _smtp._tls.DOMAIN.
package mtasts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/safenet"
	"golang.org/x/net/idna"
)

// Modes a policy can have. Testing asks senders to report failures and
// still deliver. Enforce asks them to refuse to deliver without valid TLS.
const (
	ModeTesting = "testing"
	ModeEnforce = "enforce"
	ModeNone    = "none"
)

// MaxAgeLimit is the largest max_age RFC 8461 allows, about one year.
const MaxAgeLimit = 31557600 * time.Second

// maxPolicySize caps how much of a policy file Fetch reads.
const maxPolicySize = 64 << 10

// Policy is an MTA-STS policy file.
type Policy struct {
	Mode   string
	MX     []string
	MaxAge time.Duration
}

// Validate checks the policy against RFC 8461 section 3.2.
func (p Policy) Validate() error {
	switch p.Mode {
	case ModeTesting, ModeEnforce, ModeNone:
	default:
		return fmt.Errorf("mode %q is not testing, enforce or none", p.Mode)
	}
	if p.Mode != ModeNone && len(p.MX) == 0 {
		return errors.New("the policy lists no mx host")
	}
	for _, m := range p.MX {
		if !validMXPattern(m) {
			return fmt.Errorf("mx %q is not a host name or *.host name", m)
		}
	}
	// Section 3.2: a non-negative integer of seconds, at most 31557600.
	// Zero is valid and means senders keep the policy for no time at all.
	if p.MaxAge < 0 || p.MaxAge > MaxAgeLimit || p.MaxAge%time.Second != 0 {
		return fmt.Errorf("max_age must be a whole number of seconds from 0 to %d", int64(MaxAgeLimit/time.Second))
	}
	return nil
}

// Text is the policy file, with CRLF line ends as RFC 8461 asks.
func (p Policy) Text() string {
	var b strings.Builder
	b.WriteString("version: STSv1\r\nmode: " + p.Mode + "\r\n")
	for _, m := range p.MX {
		b.WriteString("mx: " + m + "\r\n")
	}
	b.WriteString("max_age: " + strconv.FormatInt(int64(p.MaxAge/time.Second), 10) + "\r\n")
	return b.String()
}

// Covers reports whether host is one of the policy's mx patterns.
func (p Policy) Covers(host string) bool {
	for _, m := range p.MX {
		if Matches(m, host) {
			return true
		}
	}
	return false
}

// Matches says whether an mx pattern from a policy matches a host name.
// A leading "*." matches exactly one label, as RFC 8461 section 4.1 says:
// "*.example.com" matches "mx1.example.com" but not "example.com" or
// "a.b.example.com". Case and a trailing dot are ignored.
func Matches(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		label, parent, found := strings.Cut(host, ".")
		return found && label != "" && parent == rest
	}
	return pattern == host
}

func validMXPattern(m string) bool {
	m = strings.TrimPrefix(m, "*.")
	if m == "" || strings.ContainsAny(m, " \t\r\n*") || !strings.Contains(m, ".") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(m, "."), ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
}

// Parse reads a policy file. It takes CRLF or bare LF line ends, as the
// RFC 8461 grammar allows, and ignores fields it does not know.
func Parse(b []byte) (Policy, error) {
	var p Policy
	version, age := "", ""
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return Policy{}, fmt.Errorf("policy line %q has no colon", line)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "version":
			version = v
		case "mode":
			p.Mode = v
		case "mx":
			p.MX = append(p.MX, v)
		case "max_age":
			age = v
		}
	}
	if version != "STSv1" {
		return Policy{}, fmt.Errorf("policy version is %q, not STSv1", version)
	}
	n, err := strconv.ParseInt(age, 10, 64)
	if err != nil || n < 0 || age == "" || len(age) > 10 {
		return Policy{}, fmt.Errorf("policy max_age %q is not a number of seconds", age)
	}
	p.MaxAge = time.Duration(n) * time.Second
	return p, p.Validate()
}

// ValidID reports whether id fits the record's id field: 1 to 32 letters
// and digits.
func ValidID(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// NewID makes a record id from a time. Senders fetch the policy again when
// the id changes, so make a new one each time the policy changes.
func NewID(t time.Time) string { return t.UTC().Format("20060102T150405") }

// Record is the TXT value for _mta-sts.DOMAIN.
func Record(id string) (string, error) {
	if !ValidID(id) {
		return "", fmt.Errorf("id %q must be 1 to 32 letters and digits", id)
	}
	return "v=STSv1; id=" + id, nil
}

// RecordID reads the id out of a _mta-sts TXT value.
func RecordID(txt string) (string, error) {
	fields := strings.Split(txt, ";")
	if strings.TrimSpace(fields[0]) != "v=STSv1" {
		return "", errors.New("the record does not start with v=STSv1")
	}
	for _, f := range fields[1:] {
		if k, v, ok := strings.Cut(strings.TrimSpace(f), "="); ok && k == "id" {
			if !ValidID(v) {
				return "", fmt.Errorf("record id %q is not 1 to 32 letters and digits", v)
			}
			return v, nil
		}
	}
	return "", errors.New("the record has no id")
}

// ReportRecord is the TXT value for _smtp._tls.DOMAIN. Each address must be
// a mailto: or https: URI.
func ReportRecord(rua ...string) (string, error) {
	if len(rua) == 0 {
		return "", errors.New("give at least one report address")
	}
	for _, u := range rua {
		if err := checkRUA(u); err != nil {
			return "", err
		}
	}
	return "v=TLSRPTv1; rua=" + strings.Join(rua, ","), nil
}

// ReportAddresses reads the rua list out of a _smtp._tls TXT value.
func ReportAddresses(txt string) ([]string, error) {
	fields := strings.Split(txt, ";")
	if strings.TrimSpace(fields[0]) != "v=TLSRPTv1" {
		return nil, errors.New("the record does not start with v=TLSRPTv1")
	}
	for _, f := range fields[1:] {
		if k, v, ok := strings.Cut(strings.TrimSpace(f), "="); ok && k == "rua" {
			var out []string
			for _, u := range strings.Split(v, ",") {
				u = strings.TrimSpace(u)
				if err := checkRUA(u); err != nil {
					return nil, err
				}
				out = append(out, u)
			}
			return out, nil
		}
	}
	return nil, errors.New("the record has no rua")
}

func checkRUA(u string) error {
	switch {
	case strings.HasPrefix(u, "mailto:") && strings.Contains(u, "@") && !strings.ContainsAny(u, " ,;"):
		return nil
	case strings.HasPrefix(u, "https://") && len(u) > len("https://") && !strings.ContainsAny(u, " ,;"):
		return nil
	}
	return fmt.Errorf("report address %q must be mailto:ADDRESS or an https:// URL", u)
}

// URL is where senders fetch the policy for domain. It is "" when domain
// is not a host name (see Host), so nothing is fetched for it.
func URL(domain string) string {
	h, err := Host(domain)
	if err != nil {
		return ""
	}
	u := url.URL{Scheme: "https", Host: "mta-sts." + h, Path: "/.well-known/mta-sts.txt"}
	return u.String()
}

// ErrNotAHostName is returned for a domain that is not a host name. A
// domain comes from the mail being sent, so it is checked before it is
// written into a URL: anything else could name another host, a port or a
// path. Senders treat it as a domain with no policy.
var ErrNotAHostName = errors.New("the domain is not a host name, so it has no MTA-STS policy")

// Host returns domain as an ASCII host name, or ErrNotAHostName. One
// trailing dot (the root) is dropped. A Unicode name is written as its
// A-labels (IDNA2008, RFC 5891). The result must then be a host name in
// letters, digits and hyphens (RFC 1123 section 2.1, RFC 5890 section
// 2.3.1): at least two labels, each 1 to 63 octets with no hyphen at either
// end, 253 octets at most, and not an IP address. So it holds no '@', ':',
// '/', '?', '#', '%', '[' or white space, and the URL built from it names
// that host and nothing else.
func Host(domain string) (string, error) {
	d := strings.TrimSuffix(domain, ".")
	if d == "" || len(d) > 253*4 {
		return "", ErrNotAHostName
	}
	a, err := idna.Lookup.ToASCII(d)
	if err != nil {
		return "", ErrNotAHostName
	}
	a = strings.ToLower(a)
	if len(a) > 253 || net.ParseIP(a) != nil {
		return "", ErrNotAHostName
	}
	labels := strings.Split(a, ".")
	if len(labels) < 2 {
		return "", ErrNotAHostName
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", ErrNotAHostName
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrNotAHostName
			}
		}
	}
	// A top-level label of digits only would make the name read as an
	// IPv4 address in some parsers (RFC 3696 section 2).
	// So would one that starts with 0x, which the WHATWG URL parser takes
	// as a number.
	if top := labels[len(labels)-1]; strings.Trim(top, "0123456789") == "" || strings.HasPrefix(top, "0x") {
		return "", ErrNotAHostName
	}
	return a, nil
}

// ErrRedirect is returned when the policy URL answers with a redirect.
// RFC 8461 section 3.3 tells senders not to follow it.
var ErrRedirect = errors.New("the policy URL redirects, and senders do not follow redirects")

// Fetch gets and parses the policy for domain the way a sender does: over
// HTTPS with a valid certificate, no redirects, a 200 answer with media type
// text/plain. A nil client uses safenet's client with a 15 second
// timeout, which connects only to public addresses: the policy host is
// named by the recipient domain's DNS, so it may point anywhere.
func Fetch(ctx context.Context, client *http.Client, domain string) (Policy, error) {
	c := *safenet.Client(15 * time.Second)
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }
	host, err := Host(domain)
	if err != nil {
		return Policy{}, err
	}
	u := url.URL{Scheme: "https", Host: "mta-sts." + host, Path: "/.well-known/mta-sts.txt"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Policy{}, err
	}
	resp, err := c.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirect) {
			return Policy{}, ErrRedirect
		}
		return Policy{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Policy{}, fmt.Errorf("%s answered %s", u.String(), resp.Status)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "text/plain" {
		return Policy{}, fmt.Errorf("%s is served as %q, senders want text/plain", u.String(), resp.Header.Get("Content-Type"))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicySize+1))
	if err != nil {
		return Policy{}, err
	}
	if len(b) > maxPolicySize {
		return Policy{}, fmt.Errorf("%s is larger than %d bytes", u.String(), maxPolicySize)
	}
	return Parse(b)
}
