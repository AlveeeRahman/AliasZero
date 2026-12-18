package directsend

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"

	"golang.org/x/net/dns/dnsmessage"
)

func cert(t *testing.T, name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, ca bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	if parent == nil {
		parent, parentKey = tmpl, k
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func TestDANEMatchesTheServerCertificate(t *testing.T) {
	leaf, _ := cert(t, "mx.example.org", nil, nil, false)
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	ee := TLSA{Usage: 3, Selector: 1, Matching: 1, Data: spki[:]}
	if err := daneVerify([]TLSA{ee}, "mx.example.org.")(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); err != nil {
		t.Fatalf("DANE-EE 3 1 1 should match: %v", err)
	}
	// DANE-EE ignores names, as RFC 7672 section 3.1.1 says.
	if err := daneVerify([]TLSA{{Usage: 3, Selector: 0, Matching: 0, Data: leaf.Raw}}, "other.example")(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); err != nil {
		t.Fatalf("DANE-EE 3 0 0: %v", err)
	}
	wrong := append([]byte(nil), spki[:]...)
	wrong[0] ^= 1
	if err := daneVerify([]TLSA{{Usage: 3, Selector: 1, Matching: 1, Data: wrong}}, "mx.example.org")(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); err == nil {
		t.Fatal("a wrong hash must not match")
	}

	ca, caKey := cert(t, "Test CA", nil, nil, true)
	srv, _ := cert(t, "mx.example.org", ca, caKey, false)
	caHash := sha256.Sum256(ca.RawSubjectPublicKeyInfo)
	ta := TLSA{Usage: 2, Selector: 1, Matching: 1, Data: caHash[:]}
	chain := tls.ConnectionState{PeerCertificates: []*x509.Certificate{srv, ca}}
	if err := daneVerify([]TLSA{ta}, "mx.example.org")(chain); err != nil {
		t.Fatalf("DANE-TA should match through the CA in the chain: %v", err)
	}
	if err := daneVerify([]TLSA{ta}, "wrong.example.org")(chain); err == nil {
		t.Fatal("DANE-TA checks the name")
	}
	if got := usable([]TLSA{{Usage: 0}, {Usage: 1}, ee, {Usage: 3, Selector: 2}, ta}); len(got) != 2 {
		t.Fatalf("only DANE-EE and DANE-TA are usable for SMTP: %v", got)
	}
}

// fakeResolver answers TLSA and MX questions over UDP, with or without the
// AD bit, the way a validating resolver such as Unbound does.
func fakeResolver(t *testing.T, ad bool, rcode dnsmessage.RCode, tlsa []byte) string {
	t.Helper()
	return fakeResolverFor(t, ad, rcode, func(string) []byte { return tlsa })
}

// fakeResolverFor answers TLSA questions with tlsa(name), nothing when it
// returns nil.
func fakeResolverFor(t *testing.T, ad bool, rcode dnsmessage.RCode, tlsaFor func(name string) []byte) string {
	t.Helper()
	return fakeValidator(t, ad, rcode, tlsaFor, nil)
}

// fakeValidator also answers MX questions with mxFor(name), nothing when
// mxFor is nil or returns nil.
func fakeValidator(t *testing.T, ad bool, rcode dnsmessage.RCode, tlsaFor func(name string) []byte, mxFor func(name string) []*net.MX) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, AuthenticData: ad, RCode: rcode})
			b.EnableCompression()
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			var tlsa []byte
			if tlsaFor != nil {
				tlsa = tlsaFor(q.Name.String())
			}
			if rcode == dnsmessage.RCodeSuccess && q.Type == typeTLSA && tlsa != nil {
				b.UnknownResource(dnsmessage.ResourceHeader{Name: q.Name, Type: typeTLSA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.UnknownResource{Type: typeTLSA, Data: tlsa})
			}
			if mxFor != nil && rcode == dnsmessage.RCodeSuccess && q.Type == dnsmessage.TypeMX {
				for _, m := range mxFor(q.Name.String()) {
					b.MXResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.MXResource{Pref: m.Pref, MX: dnsmessage.MustNewName(m.Host)})
				}
			}
			out, err := b.Finish()
			if err == nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestDANELookupReadsValidatedTLSA(t *testing.T) {
	ctx := context.Background()
	rec := append([]byte{3, 1, 1}, make([]byte, 32)...)
	d := &DANE{Resolver: fakeResolver(t, true, dnsmessage.RCodeSuccess, rec), Timeout: 2 * time.Second}
	recs, ad, err := d.Lookup(ctx, "mx.example.org.")
	if err != nil || !ad || len(recs) != 1 || recs[0].Usage != 3 || len(recs[0].Data) != 32 {
		t.Fatalf("validated TLSA: %v %v %v", recs, ad, err)
	}
	if ok, err := d.SecureMX(ctx, "example.org"); err != nil || !ok {
		t.Fatalf("validated MX: %v %v", ok, err)
	}

	d = &DANE{Resolver: fakeResolver(t, false, dnsmessage.RCodeSuccess, rec), Timeout: 2 * time.Second}
	if _, ad, err := d.Lookup(ctx, "mx.example.org"); err != nil || ad {
		t.Fatalf("unsigned answer must not count as validated: %v %v", ad, err)
	}

	d = &DANE{Resolver: fakeResolver(t, true, dnsmessage.RCodeServerFailure, nil), Timeout: 2 * time.Second}
	if _, err := d.SecureMX(ctx, "example.org"); err == nil {
		t.Fatal("SERVFAIL (DNSSEC bogus) must be a temporary failure, not a quiet fallback")
	}
	if _, _, err := d.Lookup(ctx, "mx.example.org"); err == nil {
		t.Fatal("a failed TLSA lookup must be a temporary failure")
	}
}

func TestBuildQueryAsksForDNSSEC(t *testing.T) {
	q, id, err := buildQuery("_25._tcp.mx.example.org.", typeTLSA)
	if err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.ID != id || !h.RecursionDesired || !h.AuthenticData {
		t.Fatalf("header: %+v %v", h, err)
	}
	p.SkipAllQuestions()
	p.SkipAllAnswers()
	p.SkipAllAuthorities()
	rh, err := p.AdditionalHeader()
	if err != nil || rh.Type != dnsmessage.TypeOPT || !rh.DNSSECAllowed() {
		t.Fatalf("EDNS0 with the DO bit: %+v %v", rh, err)
	}
}

// The first MX has DANE records and is down. The second has none and shows
// a self-signed certificate, and the domain's MTA-STS policy is "enforce".
// That host is held to the policy's CA check (RFC 8461 section 4.2) and the
// mail is not sent to it. With a certificate the sender trusts, it goes.
func TestAHostWithoutTLSAStillMeetsTheMTASTSPolicy(t *testing.T) {
	leaf, key := cert(t, "b.mail.example", nil, nil, true)
	self := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	b := newMX(t, self, &mx{starttls: true})
	addr := map[string]string{"a.mail.example": "127.0.0.1:1", "b.mail.example": "127.0.0.1:" + b.port}
	tlsa := append([]byte{3, 1, 1}, make([]byte, 32)...)
	s := &Sender{
		TLS: Encrypt,
		Resolver: fakeDNS{
			mx:  map[string][]*net.MX{"mail.example": {{Host: "a.mail.example.", Pref: 5}, {Host: "b.mail.example.", Pref: 10}}},
			txt: map[string][]string{"_mta-sts.mail.example": {"v=STSv1; id=9"}},
		},
		DANE: &DANE{Timeout: 2 * time.Second, Resolver: fakeValidator(t, true, dnsmessage.RCodeSuccess, func(name string) []byte {
			if strings.HasPrefix(name, "_25._tcp.a.mail.example") {
				return tlsa
			}
			return nil
		}, mxOf("mail.example", &net.MX{Host: "a.mail.example.", Pref: 5}, &net.MX{Host: "b.mail.example.", Pref: 10}))},
		policies: map[string]cached{"mail.example": {id: "9", policy: mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"*.mail.example"}, MaxAge: time.Hour}, expires: time.Now().Add(time.Hour)}},
		Dial: func(ctx context.Context, network, hostport string) (net.Conn, error) {
			h, _, _ := net.SplitHostPort(hostport)
			return (&net.Dialer{}).DialContext(ctx, network, addr[h])
		},
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("sent to a host without TLSA records whose certificate fails the enforced MTA-STS check")
	}
	if _, ok := b.received(); ok {
		t.Fatal("delivered to the self-signed host anyway")
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	s.RootCAs = pool
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatalf("a trusted certificate on the second host should pass the policy: %v", err)
	}
}

// An answer whose question is not the one asked is refused, even with the
// right ID and the AD bit set.
func TestADANEAnswerToAnotherQuestionIsRefused(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			q.Name = dnsmessage.MustNewName("_25._tcp.other.example.")
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, AuthenticData: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			b.UnknownResource(dnsmessage.ResourceHeader{Name: q.Name, Type: typeTLSA, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.UnknownResource{Type: typeTLSA, Data: append([]byte{3, 1, 1}, make([]byte, 32)...)})
			if out, err := b.Finish(); err == nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	d := &DANE{Resolver: pc.LocalAddr().String(), Timeout: 2 * time.Second}
	if recs, _, err := d.Lookup(context.Background(), "mx.example.org."); err == nil {
		t.Fatalf("took an answer to another question: %v", recs)
	}
}
