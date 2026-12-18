// Package directsend delivers mail itself, with no outside sending service:
// it looks up the recipient domain's MX hosts and hands the message to them
// over SMTP on port 25 (RFC 5321), with STARTTLS and a DKIM signature for
// the sender's domain.
//
// TLS: every connection must use STARTTLS, and a server that does not offer
// it is never sent plain text. With TLS set to Verify (the default) the
// server's certificate must be valid for its MX name. With Encrypt the
// certificate is checked only when the recipient domain publishes an
// enforced MTA-STS policy (RFC 8461), which every big mail provider does.
//
// DANE (RFC 7672) is checked when DANE is set, through a local validating
// resolver. See dane.go.
//
// Send tries once. A temporary failure (a 4xx answer, a host that can't be
// reached, a server without STARTTLS, a DNS timeout) comes back as an error
// that is not a 5xx textproto.Error. Queue keeps such mail on disk and
// tries again. A permanent refusal (a 5xx answer, a domain with no mail
// servers) comes back as a 5xx textproto.Error.
//
// Many hosting providers block outbound port 25. aliaszero doctor checks it.
// Where it is blocked, send port 25 through a machine that allows it, over a
// WireGuard tunnel (the system routes it, nothing to set here) or a SOCKS5
// proxy (Dial).
package directsend

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
	"github.com/AlveeeRahman/AliasZero/internal/mimefix"
	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/safenet"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/tlsrpt"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/idna"
)

// TLS modes.
const (
	Verify  = "verify"  // a valid certificate on every connection
	Encrypt = "encrypt" // STARTTLS always, certificate checked under MTA-STS enforce
)

// Resolver is the DNS the sender uses. *net.Resolver implements it.
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Sender delivers to the recipient's own mail servers. It implements
// relay.Sender.
type Sender struct {
	// HelloName is the name sent in EHLO. It should be the name the
	// sending IP's reverse DNS (PTR) gives, since many servers check it.
	HelloName string
	DKIM      *DKIM
	TLS       string // Verify or Encrypt, empty means Verify
	// OnTLS, if set, is told each connection's TLS version and key exchange.
	OnTLS func(host string, info smtpout.TLSInfo)
	// Log, if set, is told about MTA-STS testing-mode failures, which are
	// reported but do not stop delivery.
	Log func(msg string, args ...any)
	// Report, if set, is told about each session for SMTP TLS Reporting
	// (RFC 8460): the policy it was checked against, the MX host, and
	// whether TLS worked or why it failed. Sessions that never got as far
	// as TLS are not reported.
	Report func(tlsrpt.Session)

	Resolver Resolver     // nil uses net.DefaultResolver
	HTTP     *http.Client // MTA-STS policy fetches, nil uses a 30s public-only client
	Port     string       // tests only, empty means 25
	// LocalOK lets the plain dialer reach loopback and private addresses.
	// Tests only: otherwise an MX record, which the recipient's domain
	// chooses, could point delivery at this server's own network.
	LocalOK bool
	RootCAs *x509.CertPool
	// DANE, when set, checks TLSA records through a validating resolver.
	DANE *DANE
	// Dial, when set, opens connections to mail servers, for example
	// through a SOCKS5 proxy. Nil dials directly.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// IPFamily ("ipv4", "ipv6" or empty for either) and SourceIP (empty for
	// the system's choice) set where connections to mail servers leave
	// from, from ALIASZERO_DIRECT_IP_FAMILY and ALIASZERO_DIRECT_SOURCE_IP.
	IPFamily string
	SourceIP net.IP

	// Policies, when set, keeps MTA-STS policies across restarts until their
	// max_age runs out (RFC 8461 sections 3.2 and 3.3). Nil keeps them in
	// memory only.
	Policies PolicyCache

	mu       sync.Mutex
	policies map[string]cached

	forReports bool // see ForReports
}

// PolicyCache stores MTA-STS policies, for example in the database.
type PolicyCache interface {
	MTASTSPolicy(ctx context.Context, domain string) (id string, p mtasts.Policy, expires time.Time, ok bool, err error)
	SaveMTASTSPolicy(ctx context.Context, domain, id string, p mtasts.Policy, expires time.Time) error
}

type cached struct {
	id      string
	policy  mtasts.Policy
	expires time.Time
}

// fetched is when the policy was fetched: max_age before it runs out.
func (c cached) fetched() time.Time { return c.expires.Add(-c.policy.MaxAge) }

// policyRefresh is how often a cached MTA-STS policy is fetched again
// before it runs out. RFC 8461 section 3.3 suggests once a day, so that
// someone who blocks the fetch near expiry can't make the policy lapse.
const policyRefresh = 24 * time.Hour

func (s *Sender) resolver() Resolver {
	if s.Resolver != nil {
		return s.Resolver
	}
	return net.DefaultResolver
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// maxMXHosts is how many MX hosts one delivery tries.
const maxMXHosts = 5

func permanent(code int, msg string) error { return &textproto.Error{Code: code, Msg: msg} }

// Send signs raw for the sender's domain and delivers it to rcpt.
func (s *Sender) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	at := strings.LastIndexByte(rcpt, '@')
	if at < 0 || at == len(rcpt)-1 {
		return permanent(553, "5.1.3 the recipient address has no domain")
	}
	// A domain in Unicode is looked up in its ASCII form (RFC 5890).
	domain, err := idna.Lookup.ToASCII(strings.TrimSuffix(rcpt[at+1:], "."))
	if err != nil || domain == "" {
		return permanent(553, "5.1.3 the recipient's domain is not a valid domain name")
	}
	domain = strings.ToLower(domain)
	// When only the domain is non-ASCII, the address goes out with the
	// domain's ASCII form, which every server takes (RFC 6531 section 3.2).
	// A non-ASCII local part still needs a server that offers SMTPUTF8.
	if local := rcpt[:at]; isASCII(local) && !isASCII(rcpt[at+1:]) {
		rcpt = local + "@" + domain
	}
	data, err := s.prepare(from, raw)
	if err != nil {
		return err
	}
	// With DANE on, the MX hosts come from the validating resolver's own
	// answer, not the system resolver: DANE authenticates delivery only
	// when the MX records are obtained securely (RFC 7672 section 2.2.1).
	// A forged MX from an unvalidated path would otherwise point at a host
	// with no TLSA records and turn DANE off. Stalwart does the same: with
	// DANE on, the MX list comes from its DNSSEC lookup and carries its
	// status (crates/smtp/src/outbound/delivery.rs, mx_lookup in
	// crates/smtp/src/outbound/dane/dnssec.rs).
	var hosts []string
	secure := false
	if s.DANE != nil {
		hosts, secure, err = s.validatedMX(ctx, domain)
	} else {
		hosts, err = s.mxHosts(ctx, domain)
	}
	if err != nil {
		return err
	}
	// DANE and MTA-STS are checked per MX host, as Stalwart's outbound
	// delivery does (crates/smtp/src/outbound/delivery.rs). A host with
	// validated, usable TLSA records is checked by DANE (RFC 7672), and an
	// MTA-STS policy never overrides a failing DANE check (RFC 8461
	// section 2). The policy is fetched whether or not DANE is in use, so a
	// host without TLSA records still gets the policy's CA-checked
	// certificate (RFC 8461 section 4.2), and under "enforce" only hosts the
	// policy lists are tried (RFC 8461 sections 4.1 and 5.1).
	policy, fetchFailed, err := s.policy(ctx, domain)
	if err != nil {
		return err
	}
	enforce := policy.Mode == mtasts.ModeEnforce
	dane := map[string][]TLSA{}
	if s.DANE != nil {
		if secure {
			// RFC 7672 section 2.1.1: a host whose TLSA lookup fails is
			// treated as unreachable and the other MX hosts are tried, as
			// Stalwart does (crates/smtp/src/outbound/delivery.rs). Only
			// when every host fails does the mail wait.
			var reachable []string
			var lookupErr error
			looked := 0
			for _, h := range hosts {
				if looked == maxMXHosts {
					break // only that many are tried, so no more lookups
				}
				if enforce && !policy.Covers(h) {
					// Dropped below without a try, so it needs no lookup
					// and does not count toward the hosts that are tried.
					reachable = append(reachable, h)
					continue
				}
				recs, ok, err := s.DANE.Lookup(ctx, h)
				if err != nil {
					lookupErr = err
					continue
				}
				reachable = append(reachable, h)
				looked++
				if u := usable(recs); ok && len(u) > 0 {
					dane[h] = u
				}
			}
			if looked == 0 && lookupErr != nil {
				return lookupErr
			}
			hosts = reachable
		}
	}
	if enforce {
		var ok []string
		for _, h := range hosts {
			if policy.Covers(h) {
				ok = append(ok, h)
			} else if s.Report != nil {
				s.Report(tlsrpt.Session{
					Policy: reportPolicy(domain, h, dane, policy, false), MX: h,
					Result: tlsrpt.ValidationFailure, Detail: "MX host not listed in the MTA-STS policy",
				})
			}
		}
		if len(ok) == 0 {
			return fmt.Errorf("directsend: no MX host of %s matches its enforced MTA-STS policy, not sent", domain)
		}
		hosts = ok
	}
	// Like Postfix (smtp_mx_address_limit), only the first few MX hosts are
	// tried, so a domain with a long list of dead or slow hosts can't hold
	// one delivery for hours. The rest wait for the next try.
	if len(hosts) > maxMXHosts {
		hosts = hosts[:maxMXHosts]
	}
	skipVerify := s.TLS == Encrypt && !enforce
	// last is the error from the last host tried. answered is the first
	// SMTP reply any host gave. When one host answered and a later one
	// could not be reached, the answer is what is handed back, so the
	// queue does not treat the whole domain as down (Postfix throttles a
	// site only when no host could be reached at all).
	var last, answered error
	// RFC 5321 section 5.1: a host that can't be reached or won't open a
	// session (a 5xx greeting, EHLO or MAIL FROM) is skipped for the next MX.
	// Only a 5xx to RCPT or DATA is an answer about this message.
	var setupRefusal *textproto.Error
	var setupRefusalHost string
	allSetupRefused := true
	for _, h := range hosts {
		c := smtpout.Relay{
			Host: h, Port: s.port(), HelloName: s.HelloName, Prepared: true,
			SkipVerify: skipVerify, RootCAs: s.RootCAs, Dial: s.Dial,
			IPFamily: s.IPFamily, SourceIP: s.SourceIP, PublicOnly: !s.LocalOK,
		}
		if recs, ok := dane[h]; ok {
			c.SkipVerify = true // the TLSA records replace the CA check
			c.VerifyConnection = daneVerify(recs, h)
		}
		tlsUp := false
		var testingErr error
		if s.Report != nil && skipVerify && policy.Mode == mtasts.ModeTesting && c.VerifyConnection == nil {
			// Under a testing policy the certificate is checked and the
			// result reported, but delivery goes ahead (RFC 8461 section 5).
			host := h
			c.VerifyConnection = func(cs tls.ConnectionState) error {
				testingErr = checkCert(cs, host, s.RootCAs)
				return nil
			}
		}
		host := h
		c.OnTLS = func(i smtpout.TLSInfo) {
			tlsUp = true
			if s.OnTLS != nil {
				s.OnTLS(host, i)
			}
		}
		err := c.Send(ctx, from, rcpt, data)
		if s.forReports && err != nil {
			if res, _ := tlsResult(err); res != "" {
				// RFC 8460 section 3: a report goes out despite TLS failures.
				err = s.sendPlain(ctx, h, from, rcpt, data)
			}
		}
		if s.Report != nil {
			s.report(domain, h, dane, policy, fetchFailed, tlsUp, testingErr, err)
		}
		if err == nil {
			return nil
		}
		err = atHost(h, err)
		var te *textproto.Error
		var se smtpout.SetupError
		var ad smtpout.AfterDataError
		switch {
		case errors.As(err, &ad):
			// The host got the whole message and then went silent, so it may
			// have taken it. Another MX would deliver a second copy, so the
			// message waits for a later try instead (RFC 5321 section
			// 4.5.3.2.6).
			return err
		case errors.As(err, &se):
			if errors.As(err, &te) && te.Code >= 500 {
				if setupRefusal == nil {
					setupRefusal, setupRefusalHost = te, h
				}
			} else {
				allSetupRefused = false
			}
		case errors.As(err, &te) && te.Code >= 500:
			return err // the domain's server refused this message; another MX would too
		default:
			allSetupRefused = false
		}
		if policy.Mode == mtasts.ModeTesting && s.Log != nil {
			s.Log("delivery to an MX host failed under an MTA-STS testing policy", "host", h, "err", redact.Err(err))
		}
		last = err
		// A reply about this mail (RCPT or DATA) outranks a refusal of the
		// session, so a 421 greeting from one host can't mark the domain
		// down when another host answered for the mail.
		if errors.As(err, &te) && (answered == nil || isSetup(answered) && !isSetup(err)) {
			answered = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if allSetupRefused && setupRefusal != nil && ctx.Err() == nil {
		// Every MX refused the session with a 5xx. Hand back the answer as a
		// plain SMTP error, so the queue treats it as final and bounces it.
		return HostError{Host: setupRefusalHost, Err: &textproto.Error{Code: setupRefusal.Code, Msg: setupRefusal.Msg}}
	}
	if answered != nil {
		last = answered
	}
	return fmt.Errorf("directsend: no mail server of %s took the message: %w", domain, last)
}

func isSetup(err error) bool {
	var se smtpout.SetupError
	return errors.As(err, &se)
}

// HostError is a delivery failure at one MX host. It names the host, so a
// delivery status notice can carry the Remote-MTA field (RFC 3464 section
// 2.3.5). Stalwart writes Remote-MTA for the same cases: an SMTP reply, a
// failed connection, a TLS failure and a DANE failure, and not for a DNS
// failure, which has no remote MTA (crates/smtp/src/queue/dsn.rs). The
// error text is the wrapped error's, unchanged.
type HostError struct {
	Host string
	Err  error
}

func (e HostError) Error() string { return e.Err.Error() }
func (e HostError) Unwrap() error { return e.Err }

// RemoteMTA is the host name for the Remote-MTA field.
func (e HostError) RemoteMTA() string { return e.Host }

// atHost names h on err, unless the failure was a DNS lookup, which never
// reached the host.
func atHost(h string, err error) error {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return err
	}
	return HostError{Host: strings.TrimSuffix(h, "."), Err: err}
}

func (s *Sender) port() string {
	if s.Port != "" {
		return s.Port
	}
	return "25"
}

// prepare makes raw final: CRLF line ends, 7-bit safe (so no server can
// re-encode it and break the signature), then DKIM-signed.
func (s *Sender) prepare(from string, raw []byte) ([]byte, error) {
	// Domains go to A-labels before folding, since an A-label is longer
	// and the folded lines must stay within 998 octets (RFC 5322 2.1.1).
	data, err := mimefix.FoldHeader(asciiDomains(crlf(smtpout.CanonicalLines(raw))))
	if err != nil {
		return nil, smtpout.ErrLongHeader
	}
	data, _ = mimefix.Fix(data, false)
	results, data := authctx.Take(data)
	data = append(s.received(time.Now()), data...)
	if s.DKIM == nil {
		return data, nil
	}
	// The signature is for the domain in the From field, since that is the
	// domain DMARC checks it against (RFC 7489 section 3.1.1). The relay
	// writes From with its own addresses, so this is a domain it has a key
	// for. The envelope sender is used only when From can't be read.
	signAs := from
	if m, err := mail.ReadMessage(bytes.NewReader(data)); err == nil {
		if a, err := mail.ParseAddress(m.Header.Get("From")); err == nil {
			signAs = a.Address
		}
	}
	at := strings.LastIndexByte(signAs, '@')
	d := signAs[at+1:]
	if at < 0 || d == "" {
		return nil, errors.New("directsend: the sender address has no domain to sign for")
	}
	d = strings.ToLower(d)
	signed, err := s.DKIM.sign(d, data)
	if err != nil {
		return nil, err
	}
	if s.DKIM.Next != nil {
		if signed, err = s.DKIM.Next.sign(d, signed); err != nil {
			return nil, err
		}
	}
	// A forward carries the receiving edge's result in an ARC set, so the
	// owner's mailbox can see how the original message checked out before
	// the relay rewrote it.
	return s.DKIM.seal(d, signed, results, time.Now())
}

// received is the one trace line for our own hop (RFC 5321 section 4.4,
// RFC 5322 section 3.6.7). It names only this server, never the hops before
// it, and it is not signed, so a later server may add its own above it.
func (s *Sender) received(now time.Time) []byte {
	name := strings.TrimSuffix(strings.TrimSpace(s.HelloName), ".")
	if name == "" || strings.ContainsAny(name, " \t\r\n;()") {
		name = "localhost"
	}
	return []byte("Received: by " + name + " (AliasZero); " + now.UTC().Format(time.RFC1123Z) + "\r\n")
}

// crlf turns every bare LF into CRLF.
func crlf(b []byte) []byte {
	n := 0
	for i, c := range b {
		if c == '\n' && (i == 0 || b[i-1] != '\r') {
			n++
		}
	}
	if n == 0 {
		return b
	}
	out := make([]byte, 0, len(b)+n)
	for i, c := range b {
		if c == '\n' && (i == 0 || b[i-1] != '\r') {
			out = append(out, '\r')
		}
		out = append(out, c)
	}
	return out
}

// mxHosts lists the hosts that take mail for domain, best first. A domain
// with no MX record takes mail at its own address (RFC 5321 section 5.1).
// A null MX (RFC 7505) or a domain that does not exist is refused for good.
func (s *Sender) mxHosts(ctx context.Context, domain string) ([]string, error) {
	mx, err := s.resolver().LookupMX(ctx, domain)
	var dnsErr *net.DNSError
	switch {
	case err == nil && len(mx) > 0:
		return mxNames(mx)
	case err == nil, errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return s.implicitMX(ctx, domain)
	}
	return nil, fmt.Errorf("directsend: MX lookup for %s: %w", domain, err)
}

// validatedMX asks the DANE resolver for the MX records of domain. It
// returns the hosts in the order to try them and whether the resolver
// validated the answer. A failed DNSSEC check (SERVFAIL) is a temporary
// failure, since it may be an attack.
func (s *Sender) validatedMX(ctx context.Context, domain string) ([]string, bool, error) {
	mx, ad, rc, err := s.DANE.mx(ctx, domain)
	if err != nil {
		return nil, false, err
	}
	switch rc {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	case dnsmessage.RCodeServerFailure:
		return nil, false, fmt.Errorf("directsend: the DNSSEC check of the MX records of %s failed", domain)
	default:
		return nil, false, fmt.Errorf("directsend: MX lookup for %s: %v", domain, rc)
	}
	secure := ad && rc == dnsmessage.RCodeSuccess
	if len(mx) == 0 {
		hosts, err := s.implicitMX(ctx, domain)
		return hosts, secure, err
	}
	// RFC 5321 section 5.1: lowest preference first, hosts of equal
	// preference in random order, as Go's own MX lookup returns them.
	rand.Shuffle(len(mx), func(i, j int) { mx[i], mx[j] = mx[j], mx[i] })
	slices.SortStableFunc(mx, func(a, b *net.MX) int { return cmp.Compare(a.Pref, b.Pref) })
	hosts, err := mxNames(mx)
	return hosts, secure, err
}

// mxNames turns sorted MX records into host names. A null MX (RFC 7505)
// says the domain takes no mail, which is final.
func mxNames(mx []*net.MX) ([]string, error) {
	if len(mx) == 1 && strings.Trim(mx[0].Host, ".") == "" {
		return nil, permanent(556, "5.1.10 the recipient domain does not accept mail (null MX)")
	}
	hosts := make([]string, 0, len(mx))
	for _, m := range mx {
		if h := strings.ToLower(strings.TrimSuffix(m.Host, ".")); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts, nil
}

// implicitMX is the domain itself as its mail server, for a domain with no
// MX records but an address (RFC 5321 section 5.1).
func (s *Sender) implicitMX(ctx context.Context, domain string) ([]string, error) {
	var dnsErr *net.DNSError
	if _, err := s.resolver().LookupHost(ctx, domain); err != nil {
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, permanent(550, "5.1.2 the recipient domain has no mail server")
		}
		return nil, fmt.Errorf("directsend: look up %s: %w", domain, err)
	}
	return []string{domain}, nil
}

// policy returns the domain's MTA-STS policy, or a policy with mode none
// when it publishes none or its policy can't be fetched. RFC 8461 section
// 3.2 says a sender keeps a fetched policy for up to max_age, and section
// 3.3 says a cached policy that hasn't run out still applies when no live
// one can be found or fetched. A policy is fetched again when the TXT
// record's id changes, and, as section 3.3 suggests, once a day before it
// runs out. A failed refresh keeps the cached policy and is logged, unless
// its mode is none.
//
// fetchFailed is true when the domain publishes an MTA-STS TXT record, no
// cached policy is left and the fetch failed, which TLS reporting counts
// as sts-policy-fetch-error.
func (s *Sender) policy(ctx context.Context, domain string) (p mtasts.Policy, fetchFailed bool, err error) {
	none := mtasts.Policy{Mode: mtasts.ModeNone}
	if s.forReports {
		return none, false, nil
	}
	now := time.Now()
	s.mu.Lock()
	c, have := s.policies[domain]
	s.mu.Unlock()
	if have && !now.Before(c.expires) {
		have = false
	}
	if !have && s.Policies != nil {
		id, p, exp, ok, err := s.Policies.MTASTSPolicy(ctx, domain)
		switch {
		case err != nil && s.Log != nil:
			s.Log("the stored MTA-STS policy could not be read", "err", redact.Err(err))
		case ok && now.Before(exp):
			c, have = cached{id: id, policy: p, expires: exp}, true
			s.mu.Lock()
			if s.policies == nil {
				s.policies = map[string]cached{}
			}
			s.policies[domain] = c
			s.mu.Unlock()
		}
	}
	id := ""
	txt, err := s.resolver().LookupTXT(ctx, "_mta-sts."+domain)
	if err == nil {
		// RFC 8461 section 3.1: the TXT records that begin with "v=STSv1;"
		// must be exactly one, and valid, or the domain has no policy here.
		var recs []string
		for _, t := range txt {
			if isSTSRecord(t) {
				recs = append(recs, t)
			}
		}
		if len(recs) == 1 {
			if v, err := mtasts.RecordID(recs[0]); err == nil {
				id = v
			}
		}
	}
	due := have && now.Sub(c.fetched()) >= policyRefresh
	if !due && (id == "" || (have && c.id == id)) {
		if have {
			return c.policy, false, nil
		}
		return none, false, nil
	}
	if id == "" {
		// A refresh with the TXT record gone keeps the id the policy came with.
		id = c.id
	}
	// The policy host is named by the recipient domain, so the default
	// client connects only to public addresses (safenet).
	client := s.HTTP
	if client == nil {
		client = safenet.Client(30 * time.Second)
	}
	p, err = mtasts.Fetch(ctx, client, domain)
	if err != nil {
		if have {
			if c.policy.Mode != mtasts.ModeNone && s.Log != nil {
				s.Log("the MTA-STS policy could not be refreshed, using the cached one until it runs out", "expires", c.expires.UTC().Format(time.RFC3339), "err", redact.Err(err))
			}
			return c.policy, false, nil
		}
		if s.Log != nil {
			s.Log("an MTA-STS policy could not be fetched, delivering as if there were none", "err", redact.Err(err))
		}
		return none, true, nil
	}
	exp := now.Add(p.MaxAge)
	s.mu.Lock()
	if s.policies == nil {
		s.policies = map[string]cached{}
	}
	if p.MaxAge > 0 {
		s.policies[domain] = cached{id: id, policy: p, expires: exp}
	} else {
		// max_age 0: apply it to this delivery and keep nothing.
		delete(s.policies, domain)
	}
	s.mu.Unlock()
	if s.Policies != nil && p.MaxAge > 0 {
		if err := s.Policies.SaveMTASTSPolicy(ctx, domain, id, p, exp); err != nil && s.Log != nil {
			s.Log("the MTA-STS policy could not be stored", "err", redact.Err(err))
		}
	}
	return p, false, nil
}

// ProbePort25 opens a TCP connection to port 25 of host and reads its
// greeting, without sending anything. aliaszero doctor uses it to find out
// whether the machine may send mail directly.
func ProbePort25(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), host string) error {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, "25"))
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4)
	if _, err := conn.Read(buf); err != nil {
		return err
	}
	if !bytes.HasPrefix(buf, []byte("220")) {
		return fmt.Errorf("unexpected greeting %q", buf)
	}
	_, _ = conn.Write([]byte("QUIT\r\n"))
	return nil
}

// isSTSRecord reports whether t begins with "v=STSv1;", with the optional
// spaces or tabs before the ";" that the record's grammar allows (RFC 8461
// section 3.1).
func isSTSRecord(t string) bool {
	rest, ok := strings.CutPrefix(t, "v=STSv1")
	return ok && strings.HasPrefix(strings.TrimLeft(rest, " \t"), ";")
}

// addressFields are the header fields whose address domains are written
// in their ASCII form before signing.
var addressFields = map[string]bool{"from": true, "sender": true, "reply-to": true, "to": true, "cc": true}

// asciiDomains writes each Unicode domain after an '@' in the address
// fields of the header section in its ASCII form (RFC 5890), so a message
// to a Unicode domain with an ASCII local part needs no SMTPUTF8 (RFC 6531
// section 3.2, RFC 6532). A domain that is not a valid name is left alone.
func asciiDomains(data []byte) []byte {
	end := bytes.Index(data, []byte("\r\n\r\n"))
	if end < 0 || isASCII(string(data[:end])) {
		return data
	}
	var out bytes.Buffer
	var field strings.Builder // one header field, its folded lines included
	name := ""
	flush := func() {
		if addressFields[name] && !isASCII(field.String()) {
			out.WriteString(asciiAfterAt(field.String()))
		} else {
			out.WriteString(field.String())
		}
		field.Reset()
	}
	for _, line := range bytes.SplitAfter(data[:end+2], []byte("\n")) {
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			flush()
			name = ""
			if i := bytes.IndexByte(line, ':'); i > 0 {
				name = strings.ToLower(strings.TrimSpace(string(line[:i])))
			}
		}
		field.Write(line)
	}
	flush()
	out.Write(data[end+2:])
	return out.Bytes()
}

// asciiAfterAt writes each domain after an '@' in a header field as its
// A-label (RFC 5890). An '@' inside a quoted string or a comment (RFC 5322
// section 3.2) is display text, not an address, and is left as it is.
func asciiAfterAt(f string) string {
	var b strings.Builder
	quoted, depth := false, 0
	for i := 0; i < len(f); i++ {
		c := f[i]
		switch {
		case c == '\\' && (quoted || depth > 0) && i+1 < len(f):
			b.WriteByte(c)
			i++
			b.WriteByte(f[i])
			continue
		case c == '"' && depth == 0:
			quoted = !quoted
		case c == '(' && !quoted:
			depth++
		case c == ')' && !quoted && depth > 0:
			depth--
		case c == '@' && !quoted && depth == 0:
			b.WriteByte(c)
			rest := f[i+1:]
			j := strings.IndexAny(rest, " \t\r\n>,;)\"(")
			if j < 0 {
				j = len(rest)
			}
			d := rest[:j]
			if !isASCII(d) {
				if a, err := idna.Lookup.ToASCII(d); err == nil {
					d = a
				}
			}
			b.WriteString(d)
			i += j
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
