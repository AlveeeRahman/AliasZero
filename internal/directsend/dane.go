package directsend

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/AlveeeRahman/AliasZero/internal/dnslist"
)

// DANE checks a receiving server's certificate against its TLSA records
// (RFC 6698, used for SMTP as RFC 7672 says). DNSSEC decides whether the
// records can be trusted, and Go's own resolver does not check DNSSEC. So
// DANE asks a validating resolver and trusts its AD (authenticated data)
// flag. That flag is only as safe as the path to the resolver, which is why
// Resolver should be one on the same machine, such as Unbound on
// 127.0.0.1:53 (RFC 6698 section 1.3 and RFC 4035 section 4.9.3).
//
// What is done: the MX hosts are taken from the validating resolver's own
// answer, since DANE authenticates delivery only when the MX records are
// obtained securely (RFC 7672 section 2.2.1). When that answer is
// validated, the TLSA records at _25._tcp.<MX host> are looked up. When validated
// usable records exist, the certificate must match one of them, and DANE
// takes the place of MTA-STS for that domain (RFC 8461 section 2).
// DANE-EE (usage 3) matches the server's own certificate, with no name or
// date check (RFC 7672 section 3.1.1). DANE-TA (usage 2) matches a
// certificate in the chain the server sends, and the server's certificate
// must chain to it and name the MX host (RFC 7672 section 3.1.2). The PKIX
// usages 0 and 1 are not used for SMTP (RFC 7672 section 3.1.3), so records
// with only those leave the usual checks in place.
//
// Not done: checking that the MX host's own address records are validated,
// and trust anchors that the server leaves out of its chain.
type DANE struct {
	Resolver string        // host:port of a local validating resolver, or a comma list of up to three
	Timeout  time.Duration // per query, zero means 5 seconds
}

// TLSA is one TLSA record.
type TLSA struct {
	Usage, Selector, Matching uint8
	Data                      []byte
}

const typeTLSA = dnsmessage.Type(52)

// usable keeps the records that can authenticate an SMTP server.
func usable(recs []TLSA) []TLSA {
	var out []TLSA
	for _, r := range recs {
		if (r.Usage == 2 || r.Usage == 3) && r.Selector <= 1 && r.Matching <= 2 {
			out = append(out, r)
		}
	}
	return out
}

// SecureMX reports whether the resolver validated the MX records of domain.
func (d *DANE) SecureMX(ctx context.Context, domain string) (bool, error) {
	_, ad, rc, err := d.query(ctx, domain, dnsmessage.TypeMX)
	if err != nil {
		return false, err
	}
	if rc == dnsmessage.RCodeServerFailure {
		// A validating resolver answers SERVFAIL when DNSSEC is broken
		// (bogus), which may be an attack: wait and try again.
		return false, fmt.Errorf("directsend: the DNSSEC check of the MX records of %s failed", domain)
	}
	return ad && rc == dnsmessage.RCodeSuccess, nil
}

// mx returns the MX records of domain from the validating resolver, whether
// it validated them, and its answer code.
func (d *DANE) mx(ctx context.Context, domain string) ([]*net.MX, bool, dnsmessage.RCode, error) {
	ans, ad, rc, err := d.query(ctx, domain, dnsmessage.TypeMX)
	if err != nil {
		return nil, false, 0, err
	}
	var out []*net.MX
	for _, a := range ans {
		if m, ok := a.Body.(*dnsmessage.MXResource); ok && a.Header.Type == dnsmessage.TypeMX {
			out = append(out, &net.MX{Host: m.MX.String(), Pref: m.Pref})
		}
	}
	return out, ad, rc, nil
}

// Lookup returns the TLSA records for SMTP on host, and whether the resolver
// validated them.
func (d *DANE) Lookup(ctx context.Context, host string) ([]TLSA, bool, error) {
	ans, ad, rc, err := d.query(ctx, "_25._tcp."+strings.TrimSuffix(host, "."), typeTLSA)
	if err != nil {
		return nil, false, err
	}
	switch rc {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	default:
		// RFC 7672 section 2.2: a failed TLSA lookup on a signed domain is
		// a temporary failure, not a reason to send without DANE.
		return nil, false, fmt.Errorf("directsend: TLSA lookup for %s failed: %v", host, rc)
	}
	var out []TLSA
	for _, a := range ans {
		if a.Header.Type != typeTLSA {
			continue
		}
		u, ok := a.Body.(*dnsmessage.UnknownResource)
		if !ok || len(u.Data) < 3 {
			continue
		}
		out = append(out, TLSA{Usage: u.Data[0], Selector: u.Data[1], Matching: u.Data[2], Data: append([]byte(nil), u.Data[3:]...)})
	}
	return out, ad, nil
}

// query asks the resolvers in Resolver in order. The next one is asked only
// when one gives no answer or SERVFAIL (internal/dnslist), so a zone whose
// DNSSEC is really broken still fails, at the last resolver. Once one gave
// SERVFAIL, a later answer without the AD bit, or no answer, is SERVFAIL
// too.
func (d *DANE) query(ctx context.Context, name string, typ dnsmessage.Type) ([]dnsmessage.Resource, bool, dnsmessage.RCode, error) {
	servers := dnslist.Split(d.Resolver)
	if len(servers) == 0 {
		return nil, false, 0, errors.New("directsend: no DNSSEC resolver")
	}
	var (
		ans []dnsmessage.Resource
		ad  bool
		rc  dnsmessage.RCode
		err error
	)
	sawServfail := false
	for _, srv := range servers {
		ans, ad, rc, err = d.queryOne(ctx, srv, name, typ)
		if !dnslist.TryNext(rc, err) {
			if dnslist.Overruled(sawServfail, ad) {
				return nil, false, dnsmessage.RCodeServerFailure, nil
			}
			break
		}
		sawServfail = sawServfail || (err == nil && rc == dnsmessage.RCodeServerFailure)
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil && sawServfail {
		return nil, false, dnsmessage.RCodeServerFailure, nil
	}
	return ans, ad, rc, err
}

func (d *DANE) queryOne(ctx context.Context, server, name string, typ dnsmessage.Type) ([]dnsmessage.Resource, bool, dnsmessage.RCode, error) {
	q, id, err := buildQuery(name, typ)
	if err != nil {
		return nil, false, 0, err
	}
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := exchange(ctx, "udp", server, q)
	if err == nil {
		var h dnsmessage.Header
		if h, err = peekHeader(resp); err == nil && h.Truncated {
			resp, err = exchange(ctx, "tcp", server, q)
		}
	}
	if err != nil {
		return nil, false, 0, fmt.Errorf("directsend: DNS query to %s: %w", server, err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, false, 0, err
	}
	if h.ID != id || !h.Response {
		return nil, false, 0, errors.New("directsend: DNS answer does not match the question")
	}
	// The answer must echo the one question asked, name and type, as a
	// stub resolver checks (RFC 5452 section 3), so a reply meant for
	// another query is not taken.
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, false, 0, err
	}
	if len(qs) != 1 || qs[0].Type != typ || qs[0].Class != dnsmessage.ClassINET ||
		!strings.EqualFold(strings.TrimSuffix(qs[0].Name.String(), "."), strings.TrimSuffix(name, ".")) {
		return nil, false, 0, errors.New("directsend: DNS answer does not match the question")
	}
	ans, err := p.AllAnswers()
	if err != nil {
		return nil, false, 0, err
	}
	return ans, h.AuthenticData, h.RCode, nil
}

func buildQuery(name string, typ dnsmessage.Type) ([]byte, uint16, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, 0, err
	}
	// AD in a query asks the resolver to report validation (RFC 6840
	// section 5.7), and DO in EDNS0 says DNSSEC data is understood.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, 0, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		return nil, 0, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, 0, err
	}
	var rh dnsmessage.ResourceHeader
	if err := rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, true); err != nil {
		return nil, 0, err
	}
	if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
		return nil, 0, err
	}
	msg, err := b.Finish()
	return msg, id, err
}

func peekHeader(b []byte) (dnsmessage.Header, error) {
	var p dnsmessage.Parser
	return p.Start(b)
}

func exchange(ctx context.Context, network, addr string, q []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if network == "udp" {
		if _, err := conn.Write(q); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	msg := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(msg, uint16(len(q)))
	copy(msg[2:], q)
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(conn, resp)
	return resp, err
}

// matches reports whether cert matches the TLSA record r.
func matches(r TLSA, cert *x509.Certificate) bool {
	var data []byte
	switch r.Selector {
	case 0:
		data = cert.Raw
	case 1:
		data = cert.RawSubjectPublicKeyInfo
	default:
		return false
	}
	switch r.Matching {
	case 0:
	case 1:
		h := sha256.Sum256(data)
		data = h[:]
	case 2:
		h := sha512.Sum512(data)
		data = h[:]
	default:
		return false
	}
	return len(data) == len(r.Data) && subtle.ConstantTimeCompare(data, r.Data) == 1
}

// errDANE marks a certificate that fails the TLSA records, which TLS
// reporting counts as tlsa-invalid (RFC 8460 section 4.3.1).
var errDANE = errors.New("directsend: DANE check failed")

// daneVerify returns a TLS check that passes when the server's certificate
// matches one of recs, as the type comment above says.
func daneVerify(recs []TLSA, host string) func(tls.ConnectionState) error {
	host = strings.TrimSuffix(host, ".")
	return func(cs tls.ConnectionState) error {
		certs := cs.PeerCertificates
		if len(certs) == 0 {
			return fmt.Errorf("%w: the server sent no certificate", errDANE)
		}
		for _, r := range recs {
			switch r.Usage {
			case 3:
				if matches(r, certs[0]) {
					return nil
				}
			case 2:
				for i := 1; i < len(certs); i++ {
					if !matches(r, certs[i]) {
						continue
					}
					roots := x509.NewCertPool()
					roots.AddCert(certs[i])
					inter := x509.NewCertPool()
					for _, c := range certs[1:i] {
						inter.AddCert(c)
					}
					if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host}); err == nil {
						return nil
					}
				}
			}
		}
		return fmt.Errorf("%w: the certificate of %s matches none of its TLSA records", errDANE, host)
	}
}
