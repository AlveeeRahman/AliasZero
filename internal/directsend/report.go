package directsend

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/textproto"
	"strconv"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/tlsrpt"
)

// reportPolicy is the policy a session to host is counted under in a TLS
// report (RFC 8460 section 4.4): its TLSA records, the MTA-STS policy, an
// MTA-STS policy that could not be fetched, or none.
func reportPolicy(domain, host string, dane map[string][]TLSA, p mtasts.Policy, fetchFailed bool) tlsrpt.Policy {
	if recs, ok := dane[host]; ok {
		strs := make([]string, len(recs))
		for i, r := range recs {
			strs[i] = fmt.Sprintf("%d %d %d %X", r.Usage, r.Selector, r.Matching, r.Data)
		}
		return tlsrpt.Policy{Type: tlsrpt.PolicyTLSA, Domain: domain, Strings: strs}
	}
	switch {
	case p.Mode == mtasts.ModeEnforce || p.Mode == mtasts.ModeTesting:
		lines := strings.Split(strings.TrimSuffix(p.Text(), "\r\n"), "\r\n")
		return tlsrpt.Policy{Type: tlsrpt.PolicySTS, Domain: domain, Strings: lines, MXHost: p.MX}
	case fetchFailed:
		return tlsrpt.Policy{Type: tlsrpt.PolicySTS, Domain: domain}
	}
	return tlsrpt.Policy{Type: tlsrpt.PolicyNone, Domain: domain}
}

// tlsResult sorts a failed delivery into an RFC 8460 section 4.3 result
// type, with a short fixed failure-reason-code. A failure that is not about
// TLS, such as a host that can't be reached, gives "" and is not counted
// (section 4.3.4 leaves transient errors out).
func tlsResult(err error) (result, reason string) {
	var te smtpout.TLSError
	var pe *textproto.Error
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	var ua x509.UnknownAuthorityError
	switch {
	case err == nil:
		return "", ""
	case errors.Is(err, smtpout.ErrNoSTARTTLS):
		return tlsrpt.StartTLSNotSupported, ""
	case !errors.As(err, &te):
		return "", ""
	case errors.As(te.Err, &pe):
		return tlsrpt.StartTLSNotSupported, "STARTTLS answered " + strconv.Itoa(pe.Code)
	case errors.Is(err, errDANE):
		return tlsrpt.TLSAInvalid, "certificate matches no TLSA record"
	case errors.As(err, &hn):
		return tlsrpt.CertificateHostMismatch, "certificate not valid for the MX host name"
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		return tlsrpt.CertificateExpired, ""
	case errors.As(err, &ci):
		return tlsrpt.CertificateNotTrusted, "certificate chain invalid"
	case errors.As(err, &ua):
		return tlsrpt.CertificateNotTrusted, "unknown certificate authority"
	}
	return tlsrpt.ValidationFailure, "TLS handshake failed"
}

// checkCert runs the certificate checks a Verify connection would, for an
// MTA-STS testing policy delivered over Encrypt: the result is reported,
// and the delivery goes ahead (RFC 8461 section 5).
func checkCert(cs tls.ConnectionState, host string, roots *x509.CertPool) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no certificate")
	}
	opts := x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: x509.NewCertPool()}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := cs.PeerCertificates[0].Verify(opts)
	return err
}

// ForReports is a sender for TLS report mail (RFC 8460 section 3). It
// skips MTA-STS and DANE and does not check certificates, uses STARTTLS
// when it works and falls back to plain text when it doesn't, since a
// report MUST be delivered despite TLS failures. Its own sessions are not
// counted, as section 3 asks.
func (s *Sender) ForReports() *Sender {
	return &Sender{
		HelloName: s.HelloName, DKIM: s.DKIM, TLS: Encrypt, Log: s.Log,
		Resolver: s.Resolver, HTTP: s.HTTP, Port: s.Port, LocalOK: s.LocalOK, RootCAs: s.RootCAs, Dial: s.Dial,
		IPFamily: s.IPFamily, SourceIP: s.SourceIP,
		forReports: true,
	}
}

// sendPlain retries a report on host in plain text after its TLS failed.
func (s *Sender) sendPlain(ctx context.Context, host, from, rcpt string, data []byte) error {
	c := smtpout.Relay{Host: host, Port: s.port(), HelloName: s.HelloName, Prepared: true, Dial: s.Dial, Plain: true,
		IPFamily: s.IPFamily, SourceIP: s.SourceIP, PublicOnly: !s.LocalOK}
	return c.Send(ctx, from, rcpt, data)
}

// report tells s.Report about one session to host. err is the delivery
// result and testingErr the certificate check made under a testing policy.
func (s *Sender) report(domain, host string, dane map[string][]TLSA, p mtasts.Policy, fetchFailed, tlsUp bool, testingErr, err error) {
	sess := tlsrpt.Session{Policy: reportPolicy(domain, host, dane, p, fetchFailed), MX: host}
	res, reason := tlsResult(err)
	switch {
	case res != "":
	case !tlsUp:
		return // never got as far as TLS
	case testingErr != nil:
		res, reason = tlsResult(smtpout.TLSError{Err: testingErr})
		if s.Log != nil {
			s.Log("an MX host failed the certificate check of an MTA-STS testing policy, delivered anyway", "host", host, "result", res)
		}
	case fetchFailed:
		res, reason = tlsrpt.STSPolicyFetchError, ""
	}
	sess.Result, sess.Detail = res, reason
	s.Report(sess)
}
