// Package mxsec tells whether a mail domain makes senders use TLS that a
// man in the middle can't strip: an MTA-STS policy in enforce mode
// (RFC 8461) or DANE TLSA records on its MX hosts in a DNSSEC-signed zone
// (RFC 7672).
//
// Line uses it to decide whether a message may fall back from Line to SMTP.
// The answer is only as good as what the SMTP relay does with it: a relay
// that ignores MTA-STS and DANE still delivers over opportunistic TLS.
package mxsec

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/AlveeeRahman/AliasZero/internal/dnslist"
	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
)

// ErrUnprotected means the domain has neither MTA-STS in enforce mode nor
// DANE, so a sender can be pushed down to plain text or a forged
// certificate.
var ErrUnprotected = errors.New("the domain has no MTA-STS policy in enforce mode and no DANE")

// TypeTLSA is the TLSA record type (RFC 6698). dnsmessage has no constant
// for it.
const TypeTLSA = dnsmessage.Type(52)

// Answer is what a DNS query returned. AD is the resolver's "authentic
// data" bit, set only when it validated the answer with DNSSEC.
type Answer struct {
	AD      bool
	Records []dnsmessage.Resource
}

// Checker answers Protected. The zero value works: it asks the first
// nameserver in /etc/resolv.conf for the MX hosts and fetches MTA-STS
// policies the way a sender does, but does not count DANE. Results are kept
// for TTL (10 minutes by default).
type Checker struct {
	// Query sends one DNS query with the DNSSEC OK bit. Tests replace it.
	Query func(ctx context.Context, name string, t dnsmessage.Type) (Answer, error)
	// TXT looks up TXT records. Defaults to net.DefaultResolver.
	TXT func(ctx context.Context, name string) ([]string, error)
	// Policy fetches an MTA-STS policy. Defaults to mtasts.Fetch.
	Policy func(ctx context.Context, domain string) (mtasts.Policy, error)
	// Server is a trusted DNSSEC-validating resolver, host:port, or a comma
	// list of up to three, the one direct sending uses for DANE
	// (ALIASZERO_DANE_RESOLVER). DANE counts
	// only when it is set, since an AD bit is only as good as the resolver
	// and the path to it (RFC 7672 section 2.1.1, RFC 4035 section 4.9.3).
	// Empty means the MX hosts come from /etc/resolv.conf and DANE is not
	// counted, as direct sending skips DANE without a resolver.
	Server string
	TTL    time.Duration
	Now    func() time.Time

	mu    sync.Mutex
	cache map[string]result
}

type result struct {
	how string
	err error
	at  time.Time
}

// Protected returns "MTA-STS enforce" or "DANE" when the domain has one of
// them, and an error wrapping ErrUnprotected when it has neither.
func (c *Checker) Protected(ctx context.Context, domain string) (string, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	now := c.now()
	ttl := c.TTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	c.mu.Lock()
	if r, ok := c.cache[domain]; ok && now.Sub(r.at) < ttl {
		c.mu.Unlock()
		return r.how, r.err
	}
	c.mu.Unlock()

	how, err := c.check(ctx, domain)
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]result{}
	}
	c.cache[domain] = result{how: how, err: err, at: now}
	c.mu.Unlock()
	return how, err
}

func (c *Checker) check(ctx context.Context, domain string) (string, error) {
	mx, mxSigned, mxErr := c.mx(ctx, domain)
	if c.Server != "" && mxErr == nil && mxSigned && len(mx) > 0 && c.dane(ctx, mx) {
		return "DANE", nil
	}
	why, ok := c.mtaSTS(ctx, domain, mx)
	if ok {
		return "MTA-STS enforce", nil
	}
	if mxErr != nil {
		return "", fmt.Errorf("%w: MX lookup failed (%v), MTA-STS: %s", ErrUnprotected, mxErr, why)
	}
	return "", fmt.Errorf("%w: MTA-STS: %s", ErrUnprotected, why)
}

// mx returns the domain's MX hosts and whether the answer was DNSSEC
// validated.
func (c *Checker) mx(ctx context.Context, domain string) ([]string, bool, error) {
	a, err := c.query(ctx, domain, dnsmessage.TypeMX)
	if err != nil {
		return nil, false, err
	}
	var hosts []string
	for _, r := range a.Records {
		if m, ok := r.Body.(*dnsmessage.MXResource); ok {
			hosts = append(hosts, strings.ToLower(strings.TrimSuffix(m.MX.String(), ".")))
		}
	}
	return hosts, a.AD, nil
}

// dane reports whether every MX host has a usable TLSA record for port 25
// that the resolver validated. A sender that checks DANE then refuses a
// forged certificate on every path to the domain. Only DANE-TA(2) and
// DANE-EE(3) are usable for SMTP; the PKIX usages 0 and 1 are not (RFC 7672
// section 3.1.3), the same records direct sending uses.
func (c *Checker) dane(ctx context.Context, mx []string) bool {
	for _, h := range mx {
		a, err := c.query(ctx, "_25._tcp."+h, TypeTLSA)
		if err != nil || !a.AD {
			return false
		}
		n := 0
		for _, r := range a.Records {
			if u, ok := r.Body.(*dnsmessage.UnknownResource); ok && r.Header.Type == TypeTLSA && usableTLSA(u.Data) {
				n++
			}
		}
		if n == 0 {
			return false
		}
	}
	return true
}

// usableTLSA reports whether the TLSA record data can authenticate an SMTP
// server: usage 2 or 3, selector 0 or 1, matching type 0, 1 or 2.
func usableTLSA(d []byte) bool {
	return len(d) > 3 && (d[0] == 2 || d[0] == 3) && d[1] <= 1 && d[2] <= 2
}

func (c *Checker) mtaSTS(ctx context.Context, domain string, mx []string) (string, bool) {
	txt := c.TXT
	if txt == nil {
		txt = net.DefaultResolver.LookupTXT
	}
	recs, err := txt(ctx, "_mta-sts."+domain)
	if err != nil {
		return "no record", false
	}
	rec := ""
	for _, r := range recs {
		if strings.HasPrefix(r, "v=STSv1") {
			if rec != "" {
				return "more than one record", false
			}
			rec = r
		}
	}
	if rec == "" {
		return "no record", false
	}
	if _, err := mtasts.RecordID(rec); err != nil {
		return "bad record: " + err.Error(), false
	}
	fetch := c.Policy
	if fetch == nil {
		fetch = func(ctx context.Context, d string) (mtasts.Policy, error) { return mtasts.Fetch(ctx, nil, d) }
	}
	p, err := fetch(ctx, domain)
	if err != nil {
		return "policy can't be used: " + err.Error(), false
	}
	if p.Mode != mtasts.ModeEnforce {
		return "mode " + p.Mode, false
	}
	if len(mx) == 0 {
		return "enforce, but the MX hosts are unknown", false
	}
	for _, h := range mx {
		if p.Covers(h) {
			return "enforce", true
		}
	}
	return "enforce, but no MX host matches the policy", false
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) query(ctx context.Context, name string, t dnsmessage.Type) (Answer, error) {
	if c.Query != nil {
		return c.Query(ctx, name, t)
	}
	servers := dnslist.Split(c.Server)
	if len(servers) == 0 {
		servers = []string{resolvConf("/etc/resolv.conf")}
	}
	// The next resolver is asked only when one gives no answer or an error
	// answer such as SERVFAIL (UDPQuery returns those as errors).
	var a Answer
	var err, servfail error
	for _, srv := range servers {
		a, err = UDPQuery(ctx, srv, name, t)
		if err == nil {
			if dnslist.Overruled(servfail != nil, a.AD) {
				return Answer{}, servfail
			}
			return a, nil
		}
		var rc rcodeError
		if errors.As(err, &rc) && rc.rc == dnsmessage.RCodeServerFailure && servfail == nil {
			servfail = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if servfail != nil {
		return Answer{}, servfail
	}
	return a, err
}

// resolvConf returns the first nameserver in path as host:53, or
// 127.0.0.1:53 when there is none.
func resolvConf(path string) string {
	b, err := os.ReadFile(path)
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				return net.JoinHostPort(f[1], "53")
			}
		}
	}
	return "127.0.0.1:53"
}

// UDPQuery sends one recursive query with the DNSSEC OK bit to server and
// returns the answer section and the AD bit. A truncated answer is an
// error, so a caller never decides on part of an answer.
func UDPQuery(ctx context.Context, server, name string, t dnsmessage.Type) (Answer, error) {
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	qn, err := dnsmessage.NewName(name)
	if err != nil {
		return Answer{}, err
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return Answer{}, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return Answer{}, err
	}
	if err := b.Question(dnsmessage.Question{Name: qn, Type: t, Class: dnsmessage.ClassINET}); err != nil {
		return Answer{}, err
	}
	if err := b.StartAdditionals(); err != nil {
		return Answer{}, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, true); err != nil {
		return Answer{}, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return Answer{}, err
	}
	msg, err := b.Finish()
	if err != nil {
		return Answer{}, err
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return Answer{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(msg); err != nil {
		return Answer{}, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return Answer{}, err
		}
		a, done, err := parseReply(buf[:n], id, qn, t)
		if done {
			return a, err
		}
	}
}

// rcodeError is an answer with an error code, such as SERVFAIL.
type rcodeError struct{ rc dnsmessage.RCode }

func (e rcodeError) Error() string { return fmt.Sprintf("DNS answer %v", e.rc) }

// parseReply reads one reply. done is false for a reply to another query,
// which is skipped.
func parseReply(b []byte, id uint16, qn dnsmessage.Name, t dnsmessage.Type) (Answer, bool, error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || h.ID != id || !h.Response {
		return Answer{}, false, nil
	}
	q, err := p.Question()
	if err != nil || !strings.EqualFold(q.Name.String(), qn.String()) || q.Type != t {
		return Answer{}, false, nil
	}
	if h.Truncated {
		return Answer{}, true, errors.New("DNS answer truncated")
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return Answer{AD: h.AuthenticData}, true, nil
	default:
		return Answer{}, true, rcodeError{h.RCode}
	}
	if err := p.SkipAllQuestions(); err != nil {
		return Answer{}, true, err
	}
	rs, err := p.AllAnswers()
	if err != nil {
		return Answer{}, true, err
	}
	return Answer{AD: h.AuthenticData, Records: rs}, true, nil
}
