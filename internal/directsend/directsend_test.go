package directsend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
	"github.com/emersion/go-msgauth/dkim"
)

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// mx is a receiving mail server on 127.0.0.1.
type mx struct {
	port     string
	starttls bool
	rcptCode string // answer to RCPT, "250 ok" by default
	mailCode string // answer to MAIL FROM, "250 ok" by default
	dropQuit bool   // close on QUIT without an answer
	dropDot  bool   // close after the end-of-data dot without an answer
	greet    string // the greeting line, "220 mx ESMTP" when empty
	mu       sync.Mutex
	data     []byte
	got      bool
	takes    int      // messages accepted with 250 after DATA
	envelope []string // MAIL FROM and RCPT TO lines as sent
}

func startMX(t *testing.T, cert tls.Certificate, ln net.Listener, m *mx) {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	_, m.port, _ = net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c, cert)
		}
	}()
}

func newMX(t *testing.T, cert tls.Certificate, m *mx) *mx {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startMX(t, cert, ln, m)
	return m
}

func (m *mx) serve(c net.Conn, cert tls.Certificate) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var conn net.Conn = c
	r := bufio.NewReader(conn)
	w := func(s string) { conn.Write([]byte(s)) }
	if m.greet != "" {
		w(m.greet + "\r\n")
		return
	}
	w("220 mx ESMTP\r\n")
	inTLS := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(cmd, "MAIL FROM") || strings.HasPrefix(cmd, "RCPT TO") {
			m.mu.Lock()
			m.envelope = append(m.envelope, strings.TrimSpace(line))
			m.mu.Unlock()
		}
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			if m.starttls && !inTLS {
				w("250-mx\r\n250 STARTTLS\r\n")
			} else {
				w("250 mx\r\n")
			}
		case cmd == "STARTTLS" && m.starttls:
			w("220 go ahead\r\n")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tc.Handshake(); err != nil {
				return
			}
			conn, r, inTLS = tc, bufio.NewReader(tc), true
		case strings.HasPrefix(cmd, "MAIL FROM"):
			if m.mailCode != "" {
				w(m.mailCode + "\r\n")
			} else {
				w("250 ok\r\n")
			}
		case strings.HasPrefix(cmd, "RCPT TO"):
			if m.rcptCode != "" {
				w(m.rcptCode + "\r\n")
			} else {
				w("250 ok\r\n")
			}
		case cmd == "DATA":
			w("354 go\r\n")
			var b bytes.Buffer
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					if m.dropDot {
						return
					}
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			m.mu.Lock()
			m.data, m.got = b.Bytes(), true
			m.takes++
			m.mu.Unlock()
			w("250 queued\r\n")
		case cmd == "QUIT":
			if !m.dropQuit {
				w("221 bye\r\n")
			}
			return
		default:
			w("502 no\r\n")
		}
	}
}

func (m *mx) received() ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.data, m.got
}

type fakeDNS struct {
	mx    map[string][]*net.MX
	hosts map[string][]string
	txt   map[string][]string
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f fakeDNS) LookupMX(_ context.Context, n string) ([]*net.MX, error) {
	if v, ok := f.mx[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}
func (f fakeDNS) LookupHost(_ context.Context, n string) ([]string, error) {
	if v, ok := f.hosts[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}
func (f fakeDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	if v, ok := f.txt[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}

const msg = "From: Support <reply+abc@relay.example>\nTo: someone@mail.example\nSubject: hello\nDate: Wed, 16 Dec 2026 21:00:00 +0000\nMessage-ID: <1@relay.example>\n\nHi there.\n"

func dkimKey(t *testing.T) *DKIM {
	t.Helper()
	k, err := NewKey(filepath.Join(t.TempDir(), "dkim.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return &DKIM{Selector: "az", Key: k}
}

func oneMX(port string) fakeDNS {
	return fakeDNS{mx: map[string][]*net.MX{"mail.example": {{Host: "localhost.", Pref: 10}}}}
}

func TestDeliversSignedOverVerifiedTLS(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	d := dkimKey(t)
	s := &Sender{HelloName: "relay.example", DKIM: d, Resolver: oneMX(m.port), Port: m.port, LocalOK: true, RootCAs: pool}
	if err := s.Send(context.Background(), "reply+abc@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatal(err)
	}
	data, ok := m.received()
	if !ok {
		t.Fatal("nothing delivered")
	}
	rec, _ := Record(d.Key)
	verifs, err := dkim.VerifyWithOptions(bytes.NewReader(data), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			if name == "az._domainkey.relay.example" {
				return []string{rec}, nil
			}
			return nil, notFound(name)
		},
	})
	if err != nil || len(verifs) != 1 || verifs[0].Err != nil || verifs[0].Domain != "relay.example" {
		t.Fatalf("signature does not verify: %v %+v", err, verifs)
	}
	if !bytes.Contains(data, []byte("\r\nHi there.\r\n")) {
		t.Fatalf("body changed: %q", data)
	}
}

func TestNoSTARTTLSIsNeverPlain(t *testing.T) {
	cert, _ := testCert(t)
	m := newMX(t, cert, &mx{starttls: false})
	s := &Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true}
	err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var te *textproto.Error
	if err == nil || (errors.As(err, &te) && te.Code >= 500) {
		t.Fatalf("want a temporary failure, got %v", err)
	}
	if _, ok := m.received(); ok {
		t.Fatal("sent without TLS")
	}
}

func TestCertificateChecks(t *testing.T) {
	cert, _ := testCert(t) // not trusted: no RootCAs given
	m := newMX(t, cert, &mx{starttls: true})
	s := &Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("verify mode sent to a server with an untrusted certificate")
	}
	s.TLS = Encrypt
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatalf("encrypt mode without MTA-STS: %v", err)
	}
	// An enforced MTA-STS policy makes the certificate count again.
	m.got = false
	s.Resolver = fakeDNS{mx: oneMX(m.port).mx, txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=1"}}}
	s.policies = map[string]cached{"mail.example": {id: "1", policy: mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"localhost"}, MaxAge: time.Hour}, expires: time.Now().Add(time.Hour)}}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("encrypt mode ignored an enforced MTA-STS policy")
	}
}

func TestEnforcedPolicyLimitsHosts(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	s := &Sender{Port: m.port, LocalOK: true, RootCAs: pool,
		Resolver: fakeDNS{mx: oneMX(m.port).mx, txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=7"}}},
		policies: map[string]cached{"mail.example": {id: "7", policy: mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"mx.mail.example"}, MaxAge: time.Hour}, expires: time.Now().Add(time.Hour)}},
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("sent to an MX host the enforced policy does not list")
	}
	if _, ok := m.received(); ok {
		t.Fatal("delivered anyway")
	}
}

func TestPermanentRefusalStops(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true, rcptCode: "550 5.1.1 no such user"})
	s := &Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true, RootCAs: pool}
	err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 550 {
		t.Fatalf("want the 550, got %v", err)
	}
}

func TestDomainAnswers(t *testing.T) {
	s := &Sender{Resolver: fakeDNS{mx: map[string][]*net.MX{"null.example": {{Host: ".", Pref: 0}}}}}
	var te *textproto.Error
	if err := s.Send(context.Background(), "a@relay.example", "x@null.example", []byte(msg)); !errors.As(err, &te) || te.Code != 556 {
		t.Fatalf("null MX: %v", err)
	}
	if err := s.Send(context.Background(), "a@relay.example", "x@gone.example", []byte(msg)); !errors.As(err, &te) || te.Code != 550 {
		t.Fatalf("no such domain: %v", err)
	}
	hosts, err := (&Sender{Resolver: fakeDNS{hosts: map[string][]string{"bare.example": {"192.0.2.1"}}}}).mxHosts(context.Background(), "bare.example")
	if err != nil || len(hosts) != 1 || hosts[0] != "bare.example" {
		t.Fatalf("implicit MX: %v %v", hosts, err)
	}
}

func TestNextMXWhenFirstIsDown(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	// The first host name does not resolve, the second is the working one.
	s := &Sender{Port: m.port, LocalOK: true, RootCAs: pool, Resolver: fakeDNS{mx: map[string][]*net.MX{"mail.example": {
		{Host: "down.invalid.", Pref: 5}, {Host: "localhost.", Pref: 10},
	}}}}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.received(); !ok {
		t.Fatal("second MX not used")
	}
}

// twoMX lists a.mail.example then b.mail.example and sends each to its own
// test server.
func twoMX(a, b *mx) *Sender {
	addr := map[string]string{"a.mail.example": "127.0.0.1:" + a.port, "b.mail.example": "127.0.0.1:" + b.port}
	return &Sender{
		TLS: Encrypt,
		Resolver: fakeDNS{mx: map[string][]*net.MX{"mail.example": {
			{Host: "a.mail.example.", Pref: 5}, {Host: "b.mail.example.", Pref: 10},
		}}},
		Dial: func(ctx context.Context, network, hostport string) (net.Conn, error) {
			h, _, _ := net.SplitHostPort(hostport)
			return (&net.Dialer{}).DialContext(ctx, network, addr[h])
		},
	}
}

func TestNextMXWhenFirstRefusesTheSession(t *testing.T) {
	cert, _ := testCert(t)
	a := newMX(t, cert, &mx{starttls: true, mailCode: "554 5.7.1 no service here"})
	b := newMX(t, cert, &mx{starttls: true})
	if err := twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.received(); !ok {
		t.Fatal("second MX not used after the first refused MAIL FROM")
	}
}

func TestEveryMXRefusingTheSessionIsFinal(t *testing.T) {
	cert, _ := testCert(t)
	a := newMX(t, cert, &mx{starttls: true, mailCode: "554 5.7.1 no service here"})
	b := newMX(t, cert, &mx{starttls: true, mailCode: "550 5.7.1 blocked"})
	err := twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 554 {
		t.Fatalf("want the first 554 as a plain SMTP error, got %v", err)
	}
	var sf interface{ SendingServiceFault() bool }
	if errors.As(err, &sf) {
		t.Fatal("the error still reads as a sending-service fault, so the queue would retry it")
	}
}

func TestRefusalOfTheRecipientDoesNotTryTheNextMX(t *testing.T) {
	cert, _ := testCert(t)
	a := newMX(t, cert, &mx{starttls: true, rcptCode: "550 5.1.1 no such user"})
	b := newMX(t, cert, &mx{starttls: true})
	err := twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 550 {
		t.Fatalf("want the 550, got %v", err)
	}
	if _, ok := b.received(); ok {
		t.Fatal("tried the next MX after the recipient was refused")
	}
}

func TestOneMXDownAndOneRefusingIsNotFinal(t *testing.T) {
	cert, _ := testCert(t)
	a := newMX(t, cert, &mx{starttls: true, mailCode: "554 5.7.1 no service here"})
	b := &mx{port: "1"} // nothing listens there
	err := twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	if err == nil {
		t.Fatal("sent with no server taking it")
	}
	var sf interface{ SendingServiceFault() bool }
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 && !(errors.As(err, &sf) && sf.SendingServiceFault()) {
		t.Fatalf("a host that could not be reached made it final: %v", err)
	}
}

func TestAddsOneReceivedLineForOurHop(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	s := &Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true, RootCAs: pool, HelloName: "out.relay.example.", DKIM: dkimKey(t)}
	in := "Received: from owner.example by mx.cloudflare.net; Wed, 16 Dec 2026 20:59:00 +0000\n" + msg
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(in)); err != nil {
		t.Fatal(err)
	}
	got, _ := m.received()
	n := strings.Count(string(got), "Received: by out.relay.example (AliasZero); ")
	if n != 1 {
		t.Fatalf("want one Received line for our hop, got %d in:\n%s", n, got)
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(got))
	if err != nil {
		t.Fatal(err)
	}
	sig := strings.ToLower(parsed.Header.Get("DKIM-Signature"))
	if sig == "" || strings.Contains(sig, "received") {
		t.Fatalf("want a DKIM signature that leaves Received out, got %q", sig)
	}
}

func TestReceivedNameFallsBack(t *testing.T) {
	line := string((&Sender{HelloName: "bad name; x"}).received(time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC)))
	if line != "Received: by localhost (AliasZero); Fri, 18 Dec 2026 01:02:03 +0000\r\n" {
		t.Fatalf("got %q", line)
	}
}

type memPolicies struct {
	mu   sync.Mutex
	rows map[string]cached
	puts int
}

func (m *memPolicies) MTASTSPolicy(_ context.Context, d string) (string, mtasts.Policy, time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.rows[d]
	return c.id, c.policy, c.expires, ok, nil
}

func (m *memPolicies) SaveMTASTSPolicy(_ context.Context, d, id string, p mtasts.Policy, exp time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string]cached{}
	}
	m.rows[d] = cached{id: id, policy: p, expires: exp}
	m.puts++
	return nil
}

// After a restart, a stored enforce policy still applies even when the
// _mta-sts TXT record has been stripped (RFC 8461 section 3.3).
func TestStoredPolicyStillAppliesAfterARestart(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	store := &memPolicies{rows: map[string]cached{"mail.example": {
		id: "7", policy: mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"mx.mail.example"}, MaxAge: time.Hour},
		expires: time.Now().Add(time.Hour),
	}}}
	s := &Sender{Port: m.port, LocalOK: true, RootCAs: pool, Resolver: oneMX(m.port), Policies: store}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("the stored enforce policy was ignored after a restart")
	}
	if _, ok := m.received(); ok {
		t.Fatal("delivered to a host the stored policy does not list")
	}
}

func TestAFetchedPolicyIsStored(t *testing.T) {
	store := &memPolicies{}
	s := &Sender{Log: func(m string, a ...any) { t.Log(m, a) }, Policies: store, Resolver: fakeDNS{txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=8"}}},
		HTTP: &http.Client{Transport: policyServer("version: STSv1\nmode: testing\nmx: mx.mail.example\nmax_age: 86400\n")}}
	p, _, err := s.policy(context.Background(), "mail.example")
	if err != nil || p.Mode != mtasts.ModeTesting {
		t.Fatalf("%+v %v", p, err)
	}
	if store.puts != 1 || store.rows["mail.example"].id != "8" {
		t.Fatalf("not stored: %+v", store.rows)
	}
}

// A policy is fetched again once a day even when the TXT id is the same,
// so blocking the fetch near expiry can't make it lapse (RFC 8461 section
// 3.3). A failed refresh keeps the cached policy.
func TestACachedPolicyIsRefreshedDaily(t *testing.T) {
	old := mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"mx.mail.example"}, MaxAge: 7 * 24 * time.Hour}
	store := &memPolicies{rows: map[string]cached{"mail.example": {
		id: "8", policy: old, expires: time.Now().Add(old.MaxAge - 25*time.Hour), // fetched 25 hours ago
	}}}
	dns := fakeDNS{txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=8"}}}
	s := &Sender{Policies: store, Resolver: dns,
		HTTP: &http.Client{Transport: policyServer("version: STSv1\nmode: enforce\nmx: mx.mail.example\nmax_age: 604800\n")}}
	p, _, err := s.policy(context.Background(), "mail.example")
	if err != nil || p.Mode != mtasts.ModeEnforce {
		t.Fatalf("a day-old policy was not refreshed: %+v %v", p, err)
	}
	if store.puts != 1 {
		t.Fatalf("the refreshed policy was not stored: %d puts", store.puts)
	}

	// A policy fetched an hour ago is used as is, with no fetch.
	fresh := &memPolicies{rows: map[string]cached{"mail.example": {id: "8", policy: old, expires: time.Now().Add(old.MaxAge - time.Hour)}}}
	s = &Sender{Policies: fresh, Resolver: dns, HTTP: &http.Client{Transport: failingTransport{t}}}
	if p, _, _ := s.policy(context.Background(), "mail.example"); p.Mode != mtasts.ModeTesting {
		t.Fatalf("fresh policy: %+v", p)
	}

	// A refresh that fails keeps the cached policy and logs it.
	stale := &memPolicies{rows: map[string]cached{"mail.example": {id: "8", policy: old, expires: time.Now().Add(old.MaxAge - 25*time.Hour)}}}
	var logged []string
	s = &Sender{Policies: stale, Resolver: dns, HTTP: &http.Client{Transport: refusing{}},
		Log: func(m string, a ...any) { logged = append(logged, m) }}
	if p, _, _ := s.policy(context.Background(), "mail.example"); p.Mode != mtasts.ModeTesting {
		t.Fatalf("failed refresh dropped the cached policy: %+v", p)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "could not be refreshed") {
		t.Fatalf("failed refresh not logged: %q", logged)
	}
}

// max_age 0 is valid (RFC 8461 section 3.2): the policy applies to this
// delivery and nothing is kept.
func TestAZeroMaxAgePolicyIsUsedButNotKept(t *testing.T) {
	store := &memPolicies{}
	s := &Sender{Policies: store, Resolver: fakeDNS{txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=9"}}},
		HTTP: &http.Client{Transport: policyServer("version: STSv1\nmode: enforce\nmx: mx.mail.example\nmax_age: 0\n")}}
	p, _, err := s.policy(context.Background(), "mail.example")
	if err != nil || p.Mode != mtasts.ModeEnforce || p.MaxAge != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	if store.puts != 0 || len(s.policies) != 0 {
		t.Fatalf("a max_age 0 policy was kept: %d puts, %d in memory", store.puts, len(s.policies))
	}
}

type failingTransport struct{ t *testing.T }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Fatal("fetched a policy that did not need fetching")
	return nil, nil
}

type refusing struct{}

func (refusing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

type policyServer string

func (p policyServer) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}},
		Body: io.NopCloser(strings.NewReader(string(p))), Request: r}, nil
}

func TestLoadKeyRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.pem")
	k, err := NewKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewKey(p); err == nil {
		t.Fatal("NewKey replaced an existing key")
	}
	l, err := LoadKey(p)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := Record(k)
	b, _ := Record(l)
	if a != b || !strings.HasPrefix(a, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("records differ: %q %q", a, b)
	}
}

// RFC 3464 section 2.3.5 and Stalwart's queue/dsn.rs: a failure at an MX
// host carries that host, for the Remote-MTA field of a delivery notice.
func TestAFailureNamesTheMXHost(t *testing.T) {
	cert, _ := testCert(t)
	var rm interface{ RemoteMTA() string }

	a := newMX(t, cert, &mx{starttls: true, rcptCode: "550 5.1.1 no such user"})
	err := twoMX(a, newMX(t, cert, &mx{starttls: true})).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	if !errors.As(err, &rm) || rm.RemoteMTA() != "a.mail.example" {
		t.Fatalf("recipient refusal: want host a.mail.example, got %v", err)
	}

	a = newMX(t, cert, &mx{starttls: true, mailCode: "554 5.7.1 no service here"})
	b := newMX(t, cert, &mx{starttls: true, mailCode: "550 5.7.1 blocked"})
	err = twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var te *textproto.Error
	if !errors.As(err, &rm) || rm.RemoteMTA() != "a.mail.example" || !errors.As(err, &te) || te.Code != 554 {
		t.Fatalf("every MX refused: want the 554 from a.mail.example, got %v", err)
	}

	err = twoMX(&mx{port: "1"}, &mx{port: "1"}).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	if !errors.As(err, &rm) || rm.RemoteMTA() != "b.mail.example" {
		t.Fatalf("no host reachable: want the last host tried, got %v", err)
	}
}

// An MX record that points at this server's own network is not dialled.
func TestALoopbackMXIsRefused(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	s := &Sender{Resolver: oneMX(m.port), Port: m.port, RootCAs: pool}
	err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	if err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if _, ok := m.received(); ok {
		t.Fatal("mail reached a loopback MX")
	}
}

// A Unicode domain is looked up in its ASCII form, and the domain is taken
// after the last @, so a quoted local part with an @ still works.
func TestUnicodeDomainAndQuotedLocalPart(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	s := &Sender{Port: m.port, LocalOK: true, RootCAs: pool, Resolver: fakeDNS{mx: map[string][]*net.MX{
		"xn--bcher-kva.example": {{Host: "localhost.", Pref: 10}},
	}}}
	for _, rcpt := range []string{"someone@bücher.example", `"a@b"@xn--bcher-kva.example`} {
		if err := s.Send(context.Background(), "a@relay.example", rcpt, []byte(msg)); err != nil {
			t.Fatalf("%s: %v", rcpt, err)
		}
	}
}

// Only the first maxMXHosts hosts are tried.
func TestOnlyTheFirstMXHostsAreTried(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	var list []*net.MX
	for i := 0; i < maxMXHosts; i++ {
		list = append(list, &net.MX{Host: fmt.Sprintf("down%d.invalid.", i), Pref: uint16(i)})
	}
	list = append(list, &net.MX{Host: "localhost.", Pref: 99})
	s := &Sender{Port: m.port, LocalOK: true, RootCAs: pool, Resolver: fakeDNS{mx: map[string][]*net.MX{"mail.example": list}}}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("a host past the limit was used")
	}
	if _, ok := m.received(); ok {
		t.Fatal("a host past the limit was used")
	}
}

// Two STSv1 records mean no policy (RFC 8461 section 3.1), so nothing is
// fetched.
func TestTwoPolicyRecordsMeanNoPolicy(t *testing.T) {
	s := &Sender{Resolver: fakeDNS{txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=8", "v=STSv1; id=9"}}},
		HTTP: &http.Client{Transport: failingTransport{t}}}
	p, _, err := s.policy(context.Background(), "mail.example")
	if err != nil || p.Mode != mtasts.ModeNone {
		t.Fatalf("%+v %v", p, err)
	}
}

// When one host answered and a later one could not be reached, the answer
// is handed back, so the queue does not take the whole domain as down.
func TestAnAnswerOutranksALaterHostThatIsDown(t *testing.T) {
	cert, _ := testCert(t)
	a := newMX(t, cert, &mx{starttls: true, rcptCode: "451 4.2.2 mailbox full"})
	b := &mx{port: "1"} // nothing listens there
	err := twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 451 {
		t.Fatalf("want the 451 from the host that answered, got %v", err)
	}
	var ne net.Error
	if errors.As(err, &ne) {
		t.Fatalf("the unreachable host's error is still in the chain: %v", err)
	}
}

// A reply about the mail from one host outranks a 421 greeting from
// another, so the domain is not taken as down.
func TestAReplyAboutTheMailOutranksABusyGreeting(t *testing.T) {
	cert, _ := testCert(t)
	a := newMX(t, cert, &mx{greet: "421 4.3.2 busy, try later"})
	b := newMX(t, cert, &mx{starttls: true, rcptCode: "451 4.2.2 mailbox full"})
	err := twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 451 {
		t.Fatalf("want the 451 about the mail, got %v", err)
	}
	if isSetup(err) {
		t.Fatalf("the session refusal is still what is handed back: %v", err)
	}
}
