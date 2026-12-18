package directsend

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
	"github.com/AlveeeRahman/AliasZero/internal/tlsrpt"
	"golang.org/x/net/dns/dnsmessage"
)

type sessions struct {
	mu   sync.Mutex
	list []tlsrpt.Session
}

func (s *sessions) add(x tlsrpt.Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, x)
}

func (s *sessions) only(t *testing.T) tlsrpt.Session {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.list) != 1 {
		t.Fatalf("want one reported session, got %+v", s.list)
	}
	return s.list[0]
}

// dialAs sends host names to local test servers.
func dialAs(addr map[string]string) func(ctx context.Context, network, hostport string) (net.Conn, error) {
	return func(ctx context.Context, network, hostport string) (net.Conn, error) {
		h, _, _ := net.SplitHostPort(hostport)
		return (&net.Dialer{}).DialContext(ctx, network, addr[h])
	}
}

func oneNamedMX(name string) map[string][]*net.MX {
	return map[string][]*net.MX{"mail.example": {{Host: name + ".", Pref: 10}}}
}

func enforced(mx ...string) map[string]cached {
	return map[string]cached{"mail.example": {id: "1", policy: mtasts.Policy{Mode: mtasts.ModeEnforce, MX: mx, MaxAge: time.Hour}, expires: time.Now().Add(time.Hour)}}
}

// A session that worked is counted under the policy it met, with no
// result type (RFC 8460 section 4.4).
func TestASuccessfulSessionIsReported(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	var got sessions
	s := &Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true, RootCAs: pool, Report: got.add}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatal(err)
	}
	r := got.only(t)
	if r.Result != "" || r.MX != "localhost" || r.Policy.Type != tlsrpt.PolicyNone || r.Policy.Domain != "mail.example" {
		t.Fatalf("%+v", r)
	}
}

// Section 4.3.1: a server with no STARTTLS is starttls-not-supported.
func TestNoSTARTTLSIsReported(t *testing.T) {
	cert, _ := testCert(t)
	m := newMX(t, cert, &mx{starttls: false})
	var got sessions
	s := &Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true, Report: got.add}
	_ = s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	if r := got.only(t); r.Result != tlsrpt.StartTLSNotSupported {
		t.Fatalf("%+v", r)
	}
}

// Section 4.3.1: a certificate for another name is
// certificate-host-mismatch, one from an unknown CA is
// certificate-not-trusted. Both are counted under the enforced MTA-STS
// policy, with its text and mx patterns.
func TestCertificateFailuresAreReported(t *testing.T) {
	cert, pool := testCert(t) // valid for "localhost" only
	m := newMX(t, cert, &mx{starttls: true})
	var got sessions
	s := &Sender{
		Resolver: fakeDNS{mx: oneNamedMX("mx.mail.example"), txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=1"}}},
		policies: enforced("mx.mail.example"), RootCAs: pool, Report: got.add,
		Dial: dialAs(map[string]string{"mx.mail.example": "127.0.0.1:" + m.port}),
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("sent to a host whose certificate names another host")
	}
	r := got.only(t)
	if r.Result != tlsrpt.CertificateHostMismatch || r.MX != "mx.mail.example" || r.Policy.Type != tlsrpt.PolicySTS ||
		len(r.Policy.MXHost) != 1 || r.Policy.MXHost[0] != "mx.mail.example" || !strings.Contains(strings.Join(r.Policy.Strings, "\n"), "mode: enforce") {
		t.Fatalf("%+v", r)
	}

	got = sessions{}
	s.RootCAs = nil
	s.Resolver = fakeDNS{mx: oneMX(m.port).mx, txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=1"}}}
	s.policies = enforced("localhost")
	s.Port, s.Dial, s.LocalOK = m.port, nil, true
	_ = s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	if r := got.only(t); r.Result != tlsrpt.CertificateNotTrusted {
		t.Fatalf("%+v", r)
	}
}

// Under an enforced policy an MX host the policy does not list is not
// tried, and the refusal is counted as validation-failure.
func TestAnUnlistedMXHostIsReported(t *testing.T) {
	var got sessions
	s := &Sender{
		Resolver: fakeDNS{mx: oneNamedMX("other.example"), txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=1"}}},
		policies: enforced("*.mail.example"), Report: got.add,
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("sent to an unlisted host")
	}
	if r := got.only(t); r.Result != tlsrpt.ValidationFailure || r.MX != "other.example" || r.Policy.Type != tlsrpt.PolicySTS {
		t.Fatalf("%+v", r)
	}
}

// RFC 8461 section 5: under a testing policy the mail still goes when the
// certificate fails, and the failure is reported.
func TestATestingPolicyReportsButDelivers(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	var got sessions
	s := &Sender{
		TLS:      Encrypt,
		Resolver: fakeDNS{mx: oneNamedMX("mx.mail.example"), txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=1"}}},
		policies: map[string]cached{"mail.example": {id: "1", policy: mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"mx.mail.example"}, MaxAge: time.Hour}, expires: time.Now().Add(time.Hour)}},
		RootCAs:  pool, Report: got.add,
		Dial: dialAs(map[string]string{"mx.mail.example": "127.0.0.1:" + m.port}),
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatalf("a testing policy stopped the mail: %v", err)
	}
	if _, ok := m.received(); !ok {
		t.Fatal("not delivered")
	}
	if r := got.only(t); r.Result != tlsrpt.CertificateHostMismatch || r.Policy.Type != tlsrpt.PolicySTS {
		t.Fatalf("%+v", r)
	}
}

// Section 4.3.2: a policy the domain announces but that can't be fetched
// is sts-policy-fetch-error. The mail goes as if there were no policy.
func TestAFailedPolicyFetchIsReported(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	var got sessions
	s := &Sender{
		Resolver: fakeDNS{mx: oneMX(m.port).mx, txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=1"}}},
		HTTP:     &http.Client{Transport: refusing{}}, Port: m.port, LocalOK: true, RootCAs: pool, Report: got.add,
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatal(err)
	}
	if r := got.only(t); r.Result != tlsrpt.STSPolicyFetchError || r.Policy.Type != tlsrpt.PolicySTS || len(r.Policy.Strings) != 0 {
		t.Fatalf("%+v", r)
	}
}

// Section 4.3.1: a certificate that matches no TLSA record is
// tlsa-invalid, counted under the TLSA policy with its records.
func TestADANEFailureIsReported(t *testing.T) {
	cert, _ := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	tlsa := append([]byte{3, 1, 1}, make([]byte, 32)...)
	var got sessions
	s := &Sender{
		Resolver: fakeDNS{mx: oneNamedMX("mx.mail.example")},
		DANE: &DANE{Timeout: 2 * time.Second, Resolver: fakeValidator(t, true, dnsmessage.RCodeSuccess, func(name string) []byte {
			if strings.HasPrefix(name, "_25._tcp.mx.mail.example") {
				return tlsa
			}
			return nil
		}, mxOf("mail.example", &net.MX{Host: "mx.mail.example.", Pref: 10}))},
		Report: got.add,
		Dial:   dialAs(map[string]string{"mx.mail.example": "127.0.0.1:" + m.port}),
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("sent to a host whose certificate fails its TLSA record")
	}
	r := got.only(t)
	if r.Result != tlsrpt.TLSAInvalid || r.Policy.Type != tlsrpt.PolicyTLSA || len(r.Policy.Strings) != 1 || !strings.HasPrefix(r.Policy.Strings[0], "3 1 1 0000") {
		t.Fatalf("%+v", r)
	}
}

// RFC 8460 section 3: a report is delivered despite TLS failures, and its
// own session is not counted. A report server without STARTTLS gets the
// report in plain text, and a self-signed certificate is accepted.
func TestReportMailGoesDespiteTLSFailures(t *testing.T) {
	cert, _ := testCert(t)
	var got sessions
	for _, starttls := range []bool{false, true} {
		m := newMX(t, cert, &mx{starttls: starttls})
		s := (&Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true, Report: got.add,
			policies: enforced("other.example")}).ForReports()
		if err := s.Send(context.Background(), "tls-reports@relay.example", "tls@mail.example", []byte(msg)); err != nil {
			t.Fatalf("starttls=%v: %v", starttls, err)
		}
		if _, ok := m.received(); !ok {
			t.Fatalf("starttls=%v: report not delivered", starttls)
		}
	}
	if len(got.list) != 0 {
		t.Fatalf("report sessions were counted: %+v", got.list)
	}
}

// RFC 8460 section 5.3: the DKIM signature on a report covers
// TLS-Report-Domain and TLS-Report-Submitter.
func TestReportMailSignatureCoversTheReportFields(t *testing.T) {
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	raw := tlsrpt.Mail("tls-reports@relay.example", "tls@mail.example", "relay.example",
		tlsrpt.Report{Domain: "mail.example", ID: "x", Start: start, End: start.Add(24 * time.Hour)}, tlsrpt.Gzip([]byte("{}")), start)
	s := &Sender{HelloName: "relay.example", DKIM: dkimKey(t)}
	data, err := s.prepare("tls-reports@relay.example", raw)
	if err != nil {
		t.Fatal(err)
	}
	sig := fieldOf(string(data), "dkim-signature")
	h := strings.ToLower(strings.Join(strings.Fields(ttags(sig)["h"]), ""))
	for _, f := range []string{"tls-report-domain", "tls-report-submitter", "auto-submitted"} {
		if !strings.Contains(":"+h+":", ":"+f+":") {
			t.Fatalf("h= lacks %s: %q", f, h)
		}
	}
}
