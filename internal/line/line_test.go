package line

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/quic-go/quic-go"
)

// Test domains are made up. example.net sends, example.org receives.
const (
	sendDomain = "example.net"
	recvDomain = "example.org"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newID(t *testing.T) *Identity {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewIdentity(k)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type got struct {
	from, rcpt string
	raw        []byte
}

type fakeHandler struct {
	mu   sync.Mutex
	msgs []got
	err  error
	wait chan struct{}
}

func (h *fakeHandler) Handle(_ context.Context, from, rcpt string, raw []byte) (relay.Result, error) {
	if h.wait != nil {
		<-h.wait
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.msgs = append(h.msgs, got{from, rcpt, bytes.Clone(raw)})
	if h.err != nil {
		return "", h.err
	}
	return relay.Forwarded, nil
}

func (h *fakeHandler) setErr(err error) {
	h.mu.Lock()
	h.err = err
	h.mu.Unlock()
}

func (h *fakeHandler) all() []got {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices_clone(h.msgs)
}

func slices_clone(g []got) []got { return append([]got(nil), g...) }

type fakeSMTP struct {
	mu   sync.Mutex
	sent []string
}

func (f *fakeSMTP) Send(_ context.Context, from, rcpt string, _ []byte) error {
	f.mu.Lock()
	f.sent = append(f.sent, rcpt)
	f.mu.Unlock()
	return nil
}

func (f *fakeSMTP) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

type fakeDNS struct {
	recs []*net.SRV
	err  error
	n    int
}

func (f *fakeDNS) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	f.n++
	return "", f.recs, f.err
}

// pair is a running receiving server and a sender pointed at it.
type pair struct {
	srv      *Server
	h        *fakeHandler
	addr     string
	client   *Client
	sender   *Sender
	smtp     *fakeSMTP
	srvPin   string
	clientID *Identity
}

func newPair(t *testing.T, mutate func(s *Server, client *Identity)) *pair {
	t.Helper()
	srvID, cliID := newID(t), newID(t)
	h := &fakeHandler{}
	srv := &Server{
		Identity: srvID, Domain: recvDomain,
		Peers:   map[string][]string{cliID.Pin: {sendDomain}},
		Handler: h, RequirePQ: true, Stats: &Stats{}, Log: quiet(),
	}
	if mutate != nil {
		mutate(srv, cliID)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx, pc)
	cl := &Client{Identity: cliID, RequirePQ: true}
	smtp := &fakeSMTP{}
	p := &pair{srv: srv, h: h, addr: pc.LocalAddr().String(), client: cl, smtp: smtp, srvPin: srvID.Pin, clientID: cliID}
	p.sender = &Sender{
		Client:    cl,
		Peers:     map[string]Peer{recvDomain: {Domain: recvDomain, Pin: srvID.Pin, Addr: p.addr}},
		Discovery: &Discovery{Resolver: &fakeDNS{}},
		Fallback:  smtp, Stats: &Stats{}, Log: quiet(),
	}
	t.Cleanup(func() { cl.Close(); cancel(); pc.Close() })
	return p
}

// A signed and encrypted S/MIME body and an armored PGP body, with CRLF line
// ends, a bare LF, trailing spaces and bytes that are not valid UTF-8. Line
// must hand them over unchanged.
var smimeMail = []byte("From: a@example.net\r\nTo: b@example.org\r\nSubject: Encrypted\r\n" +
	"MIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\r\n" +
	"Content-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAxggFAMIIBPAIBADAkMBgxFjAUBgNVBAMMDWV4YW1w  \r\n" +
	"bGUub3JnAgEBMA0GCSqGSIb3DQEBAQUABIIBAH\n\xff\xfe\x00raw\r\n")

var pgpMail = []byte("From: a@example.net\r\nTo: b@example.org\r\nSubject: PGP\r\n" +
	"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b\"\r\n\r\n" +
	"--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b\r\n" +
	"Content-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA1x2y3z4\r\n=AbCd\r\n-----END PGP MESSAGE-----\r\n--b--\r\n")

func TestFrameRoundTrip(t *testing.T) {
	var b bytes.Buffer
	e := Envelope{From: "a@example.net", Rcpt: "b@example.org", Raw: smimeMail}
	if err := writeEnvelope(&b, e); err != nil {
		t.Fatal(err)
	}
	from, rcpt, n, err := readHeader(&b)
	if err != nil || from != e.From || rcpt != e.Rcpt || n != len(smimeMail) {
		t.Fatalf("header: %q %q %d %v", from, rcpt, n, err)
	}
	if !bytes.Equal(b.Bytes(), smimeMail) {
		t.Fatal("body changed")
	}
	var big bytes.Buffer
	big.Write(magic[:])
	big.Write([]byte{0, 1, 0, 1, 0x02, 0, 0, 0}) // 32 MiB announced
	big.WriteString("ab")
	if _, _, _, err := readHeader(&big); !errors.Is(err, errTooLarge) {
		t.Fatalf("want errTooLarge, got %v", err)
	}
	if _, _, _, err := readHeader(strings.NewReader("HTTP/1.1 200 OK\r\n")); err == nil {
		t.Fatal("wrong magic accepted")
	}
}

func TestReplyRoundTrip(t *testing.T) {
	var b bytes.Buffer
	writeReply(&b, 451, "busy\nnow")
	r, err := readReply(&b)
	if err != nil || r.Code != 451 || strings.Contains(r.Text, "\n") || !r.Temporary() {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestParsePeers(t *testing.T) {
	id := newID(t)
	ps, err := ParsePeers("Example.org=" + id.Pin + "@line.example.org:7443, example.com=" + id.Pin)
	if err != nil {
		t.Fatal(err)
	}
	if ps["example.org"].Addr != "line.example.org:7443" || ps["example.com"].Addr != "" {
		t.Fatalf("%+v", ps)
	}
	for _, bad := range []string{
		"example.org", "example.org=sha256/short", "=" + id.Pin,
		"example.org=" + id.Pin + "@nohost", "a.org=" + id.Pin + ",a.org=" + id.Pin,
	} {
		if _, err := ParsePeers(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	cs, err := ParseClients("laptop=" + id.Pin)
	if err != nil || cs[id.Pin] != "laptop" {
		t.Fatalf("%v %v", cs, err)
	}
}

func TestKeyFile(t *testing.T) {
	path := t.TempDir() + "/line.key"
	id, err := GenerateKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadKeyFile(path)
	if err != nil || back.Pin != id.Pin || !ValidPin(id.Pin) {
		t.Fatalf("%v %s %s", err, back.Pin, id.Pin)
	}
	if _, err := GenerateKeyFile(path); err == nil {
		t.Fatal("overwrote an existing key")
	}
}

func TestDiscovery(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	dns := &fakeDNS{recs: []*net.SRV{
		{Target: "backup.example.org.", Port: 7443, Priority: 20, Weight: 0},
		{Target: "line.example.org.", Port: 7443, Priority: 10, Weight: 5},
	}}
	d := &Discovery{Resolver: dns, Now: func() time.Time { return now }}
	addr, err := d.Lookup(context.Background(), recvDomain)
	if err != nil || addr != "line.example.org:7443" {
		t.Fatalf("%q %v", addr, err)
	}
	d.Lookup(context.Background(), recvDomain)
	if dns.n != 1 {
		t.Fatalf("cached answer not used, %d lookups", dns.n)
	}

	none := &fakeDNS{err: &net.DNSError{Err: "no such host", IsNotFound: true}}
	d = &Discovery{Resolver: none}
	if _, err := d.Lookup(context.Background(), "example.com"); !errors.Is(err, ErrNotAdvertised) {
		t.Fatalf("want ErrNotAdvertised, got %v", err)
	}
	d.Lookup(context.Background(), "example.com")
	if none.n != 1 {
		t.Fatal("a missing record was not cached")
	}

	dot := &fakeDNS{recs: []*net.SRV{{Target: ".", Port: 0}}}
	if _, err := (&Discovery{Resolver: dot}).Lookup(context.Background(), "example.com"); !errors.Is(err, ErrNotAdvertised) {
		t.Fatalf("\".\" target: want ErrNotAdvertised, got %v", err)
	}

	broken := &fakeDNS{err: &net.DNSError{Err: "server misbehaving", IsTemporary: true}}
	d = &Discovery{Resolver: broken}
	if _, err := d.Lookup(context.Background(), "example.com"); err == nil || errors.Is(err, ErrNotAdvertised) {
		t.Fatalf("want a DNS error, got %v", err)
	}
	d.Lookup(context.Background(), "example.com")
	if broken.n != 2 {
		t.Fatal("a DNS failure was cached")
	}
}

func TestDeliverPostQuantumPassThrough(t *testing.T) {
	p := newPair(t, nil)
	for _, m := range [][]byte{smimeMail, pgpMail} {
		if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, m); err != nil {
			t.Fatal(err)
		}
	}
	msgs := p.h.all()
	if len(msgs) != 2 || p.smtp.n() != 0 {
		t.Fatalf("line got %d, smtp got %d", len(msgs), p.smtp.n())
	}
	ar := string(authResults(recvDomain, sendDomain))
	for i, want := range [][]byte{smimeMail, pgpMail} {
		raw := msgs[i].raw
		if !strings.HasPrefix(string(raw), ar) || !bytes.Equal(raw[len(ar):], want) {
			t.Fatalf("message %d changed in transit", i)
		}
	}
	st := p.sender.Stats.Snapshot().Peers[recvDomain]
	if st.Delivered != 2 || len(st.Fallbacks) != 0 {
		t.Fatalf("%+v", st)
	}
	// Both messages used one connection with a hybrid key exchange.
	if len(p.client.conns) != 1 {
		t.Fatalf("%d connections", len(p.client.conns))
	}
	for _, qc := range p.client.conns {
		if g := qc.ConnectionState().TLS.CurveID; g != tls.X25519MLKEM768 {
			t.Fatalf("key exchange %v", g)
		}
	}
}

func TestNotALinePeerIsNotAFallback(t *testing.T) {
	p := newPair(t, nil)
	dns := &fakeDNS{}
	p.sender.Discovery.Resolver = dns
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "someone@gmail.example", smimeMail); err != nil {
		t.Fatal(err)
	}
	st := p.sender.Stats.Snapshot()
	if p.smtp.n() != 1 || dns.n != 0 || st.NotLinePeer != 1 || len(st.Peers) != 0 {
		t.Fatalf("smtp %d dns %d status %+v", p.smtp.n(), dns.n, st)
	}
}

func TestNotAdvertisedIsNotAFallback(t *testing.T) {
	p := newPair(t, nil)
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin}
	p.sender.Discovery.Resolver = &fakeDNS{err: &net.DNSError{Err: "no such host", IsNotFound: true}}
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatal(err)
	}
	st := p.sender.Stats.Snapshot().Peers[recvDomain]
	if p.smtp.n() != 1 || st.NotAdvertised != 1 || len(st.Fallbacks) != 0 || st.FallbackRate() != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestSRVDiscoveryDelivers(t *testing.T) {
	p := newPair(t, nil)
	host, port, _ := net.SplitHostPort(p.addr)
	var portN uint16
	for _, c := range port {
		portN = portN*10 + uint16(c-'0')
	}
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin}
	p.sender.Discovery.Resolver = &fakeDNS{recs: []*net.SRV{{Target: host, Port: portN, Priority: 1}}}
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, pgpMail); err != nil {
		t.Fatal(err)
	}
	if len(p.h.all()) != 1 || p.smtp.n() != 0 {
		t.Fatal("not delivered over Line")
	}
}

// fallbackCase sends one message and returns the reason counted.
func fallbackCase(t *testing.T, p *pair) string {
	t.Helper()
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatalf("send: %v", err)
	}
	if p.smtp.n() != 1 || len(p.h.all()) != 0 {
		t.Fatalf("smtp %d line %d", p.smtp.n(), len(p.h.all()))
	}
	st := p.sender.Stats.Snapshot().Peers[recvDomain]
	if len(st.Fallbacks) != 1 {
		t.Fatalf("fallbacks %+v", st.Fallbacks)
	}
	for r := range st.Fallbacks {
		return r
	}
	return ""
}

// blackhole reads and drops UDP, like a firewall that drops QUIC.
func blackhole(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String()
}

func TestFallbackUDPTimeoutThenCooldown(t *testing.T) {
	p := newPair(t, nil)
	p.client.HandshakeTimeout = 300 * time.Millisecond
	addr := blackhole(t)
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin, Addr: addr}
	start := time.Now()
	if r := fallbackCase(t, p); r != ReasonUDPTimeout {
		t.Fatalf("reason %s", r)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("fallback took %v", took)
	}
	// The next message does not wait for another timeout.
	start = time.Now()
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("cooldown did not skip Line")
	}
	st := p.sender.Stats.Snapshot().Peers[recvDomain]
	if st.Fallbacks[ReasonUDPCooldown] != 1 || st.FallbackRate() != 1 {
		t.Fatalf("%+v", st)
	}
	// After the cooldown Line is tried again.
	later := time.Now().Add(Cooldown + time.Second)
	p.sender.Now = func() time.Time { return later }
	p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail)
	if n := p.sender.Stats.Snapshot().Peers[recvDomain].Fallbacks[ReasonUDPTimeout]; n != 2 {
		t.Fatalf("Line not retried after cooldown, udp_timeout=%d", n)
	}
}

func TestFallbackUDPUnreachable(t *testing.T) {
	p := newPair(t, nil)
	// No route to this documentation address in the test network.
	p.client.HandshakeTimeout = 300 * time.Millisecond
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin, Addr: "[2001:db8::1]:7443"}
	r := fallbackCase(t, p)
	if r != ReasonUDPUnreachable && r != ReasonUDPTimeout {
		t.Fatalf("reason %s", r)
	}
	t.Logf("documentation address gave %s", r)
}

func TestFallbackHandshakeWrongPin(t *testing.T) {
	p := newPair(t, nil)
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: newID(t).Pin, Addr: p.addr}
	if r := fallbackCase(t, p); r != ReasonHandshake {
		t.Fatalf("reason %s", r)
	}
}

func TestFallbackHandshakeUnknownClient(t *testing.T) {
	p := newPair(t, func(s *Server, _ *Identity) { s.Peers = map[string][]string{} })
	if r := fallbackCase(t, p); r != ReasonHandshake {
		t.Fatalf("reason %s", r)
	}
}

func TestFallbackPQNotMet(t *testing.T) {
	p := newPair(t, func(s *Server, _ *Identity) { s.RequirePQ = false; s.groups = []tls.CurveID{tls.X25519} })
	if r := fallbackCase(t, p); r != ReasonPQ {
		t.Fatalf("reason %s", r)
	}
}

func TestPreferPQAcceptsClassicalPeer(t *testing.T) {
	p := newPair(t, func(s *Server, _ *Identity) { s.RequirePQ = false; s.groups = []tls.CurveID{tls.X25519} })
	p.client.RequirePQ = false
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatal(err)
	}
	if len(p.h.all()) != 1 {
		t.Fatal("not delivered")
	}
}

func TestServerRequiresPQ(t *testing.T) {
	p := newPair(t, nil)
	// A client that offers only classical key exchange is refused.
	p.client.RequirePQ = false
	p.client.groups = []tls.CurveID{tls.X25519}
	// The server closes the connection as soon as it sees a classical key
	// exchange, before reading any stream.
	if r := fallbackCase(t, p); r != ReasonPQ {
		t.Fatalf("reason %s", r)
	}
}

func TestFallbackDNSError(t *testing.T) {
	p := newPair(t, nil)
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin}
	p.sender.Discovery.Resolver = &fakeDNS{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
	if r := fallbackCase(t, p); r != ReasonDNS {
		t.Fatalf("reason %s", r)
	}
}

func TestRequireModeNeverFallsBack(t *testing.T) {
	p := newPair(t, nil)
	p.sender.Require = true
	p.client.HandshakeTimeout = 300 * time.Millisecond
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin, Addr: blackhole(t)}
	err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail)
	if !errors.Is(err, ErrLineRequired) || p.smtp.n() != 0 {
		t.Fatalf("err %v smtp %d", err, p.smtp.n())
	}
	var rej relay.Rejected
	if errors.As(err, &rej) {
		t.Fatal("require mode turned a network problem into a rejection")
	}
}

func TestPeerAnswers(t *testing.T) {
	p := newPair(t, nil)
	p.h.setErr(relay.Rejected{Reason: "unknown alias"})
	err := p.sender.Send(context.Background(), "relay@"+sendDomain, "x@"+recvDomain, smimeMail)
	var rej relay.Rejected
	if !errors.As(err, &rej) || p.smtp.n() != 0 {
		t.Fatalf("5xx: %v", err)
	}
	p.h.setErr(relay.ErrBusy)
	err = p.sender.Send(context.Background(), "relay@"+sendDomain, "x@"+recvDomain, smimeMail)
	if err == nil || errors.As(err, &rej) || p.smtp.n() != 0 {
		t.Fatalf("4xx: %v", err)
	}
}

func TestPeerMustSendFromItsDomain(t *testing.T) {
	p := newPair(t, nil)
	err := p.sender.Send(context.Background(), "ceo@bank.example", "owner@"+recvDomain, smimeMail)
	var rej relay.Rejected
	if !errors.As(err, &rej) || len(p.h.all()) != 0 {
		t.Fatalf("%v", err)
	}
	if err := p.sender.Send(context.Background(), "bounce@mail."+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatalf("subdomain refused: %v", err)
	}
}

// One install can serve several domains with one Line key. Its peers list
// it once per domain, and mail from any of them is accepted.
func TestPeerWithSeveralDomains(t *testing.T) {
	const second = "second.example"
	p := newPair(t, func(s *Server, c *Identity) {
		s.Peers = map[string][]string{c.Pin: {second, sendDomain}}
	})
	if err := p.sender.Send(context.Background(), "help@"+second, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatalf("second domain refused: %v", err)
	}
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatalf("first domain refused: %v", err)
	}
	err := p.sender.Send(context.Background(), "ceo@bank.example", "owner@"+recvDomain, smimeMail)
	var rej relay.Rejected
	if !errors.As(err, &rej) {
		t.Fatalf("other domain: %v", err)
	}
	msgs := p.h.all()
	if len(msgs) != 2 {
		t.Fatalf("got %d messages, want 2", len(msgs))
	}
	if !bytes.Contains(msgs[0].raw, []byte("pinned key of peer "+second+")")) ||
		!bytes.Contains(msgs[1].raw, []byte("pinned key of peer "+sendDomain+")")) {
		t.Fatal("Authentication-Results does not name the domain the mail came from")
	}
}

func TestTooLarge(t *testing.T) {
	p := newPair(t, nil)
	big := make([]byte, MaxMessage+1)
	err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, big)
	var rej relay.Rejected
	if !errors.As(err, &rej) || p.smtp.n() != 0 {
		t.Fatalf("%v", err)
	}
}

func TestClientRoleKeepsHeaders(t *testing.T) {
	p := newPair(t, func(s *Server, c *Identity) {
		s.Clients = map[string]string{c.Pin: "worker"}
		s.Peers = map[string][]string{}
	})
	if err := p.sender.Send(context.Background(), "anyone@elsewhere.example", "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatal(err)
	}
	if m := p.h.all(); len(m) != 1 || !bytes.Equal(m[0].raw, smimeMail) {
		t.Fatal("client mail changed")
	}
}

func TestBulkCapPerPeer(t *testing.T) {
	p := newPair(t, nil)
	p.h.wait = make(chan struct{})
	big := append([]byte("From: relay@"+sendDomain+"\r\n\r\n"), bytes.Repeat([]byte("A"), BulkSize+1)...)
	errs := make(chan error, MaxBulkPerPeer+1)
	for range MaxBulkPerPeer {
		go func() { errs <- p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, big) }()
	}
	// Wait until the server holds all of them.
	deadline := time.Now().Add(10 * time.Second)
	for {
		p.srv.mu.Lock()
		n := p.srv.bulk[sendDomain]
		p.srv.mu.Unlock()
		if n == MaxBulkPerPeer {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server holds %d", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, big)
	var rep Reply
	if err == nil || !strings.Contains(err.Error(), "451") {
		t.Fatalf("fifth large message: %v", err)
	}
	_ = rep
	// A small message is not held up by the large ones.
	smallDone := make(chan error, 1)
	go func() {
		smallDone <- p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail)
	}()
	close(p.h.wait)
	for range MaxBulkPerPeer {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if err := <-smallDone; err != nil {
		t.Fatal(err)
	}
}

func TestQuantileAndStatusFile(t *testing.T) {
	var ds []time.Duration
	for i := 1; i <= 100; i++ {
		ds = append(ds, time.Duration(i)*time.Millisecond)
	}
	if Quantile(ds, 0.5) != 50*time.Millisecond || Quantile(ds, 0.99) != 99*time.Millisecond {
		t.Fatal("quantile")
	}
	s := &Stats{}
	s.Fallback(recvDomain, ReasonUDPTimeout)
	s.Delivered(recvDomain, Delivery{Took: 20 * time.Millisecond})
	s.Delivered(recvDomain, Delivery{Took: 40 * time.Millisecond})
	path := t.TempDir() + "/line-status.json"
	if err := s.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	st, err := ReadStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	ps := st.Peers[recvDomain]
	if ps.Delivered != 2 || ps.Fallbacks[ReasonUDPTimeout] != 1 || ps.FallbackRate() < 0.33 || ps.FallbackRate() > 0.34 {
		t.Fatalf("%+v", ps)
	}
}

func TestProtectedFallbackHoldsMailForAnUnprotectedPeer(t *testing.T) {
	p := newPair(t, nil)
	p.client.HandshakeTimeout = 300 * time.Millisecond
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin, Addr: blackhole(t)}
	asked := ""
	p.sender.Guard = func(_ context.Context, d string) (string, error) {
		asked = d
		return "", errors.New("no MTA-STS enforce, no DANE")
	}
	err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail)
	if !errors.Is(err, ErrUnprotectedFallback) || p.smtp.n() != 0 || asked != recvDomain {
		t.Fatalf("err %v smtp %d asked %q", err, p.smtp.n(), asked)
	}
	var rej relay.Rejected
	if errors.As(err, &rej) {
		t.Fatal("a held fallback became a rejection, the mail would be lost")
	}
}

func TestProtectedFallbackGoesToAProtectedPeer(t *testing.T) {
	p := newPair(t, nil)
	p.client.HandshakeTimeout = 300 * time.Millisecond
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin, Addr: blackhole(t)}
	p.sender.Guard = func(context.Context, string) (string, error) { return "MTA-STS enforce", nil }
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil || p.smtp.n() != 1 {
		t.Fatalf("err %v smtp %d", err, p.smtp.n())
	}
}

func TestGuardIsNotAskedForMailToNonPeers(t *testing.T) {
	p := newPair(t, nil)
	p.sender.Guard = func(context.Context, string) (string, error) {
		t.Fatal("guard asked for a domain that is not a Line peer")
		return "", nil
	}
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "jane@gmail.example", smimeMail); err != nil || p.smtp.n() != 1 {
		t.Fatalf("err %v smtp %d", err, p.smtp.n())
	}
}

// The server stops reading once it has answered. If that reaches the client
// before the client closes its side of the stream, Close fails, but the
// message was already accepted. The client must go by the 250, or the
// queue sends the message a second time.
func TestAnAnswerBeforeCloseStillCounts(t *testing.T) {
	p := newPair(t, nil)
	afterWrite = func(str *quic.Stream) {
		// The write side's context ends when the server's STOP_SENDING
		// arrives, which it sends right after its answer.
		select {
		case <-str.Context().Done():
		case <-time.After(10 * time.Second):
			t.Error("the server never stopped reading")
		}
	}
	t.Cleanup(func() { afterWrite = nil })
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatalf("accepted message reported as failed: %v", err)
	}
	if n := len(p.h.all()); n != 1 {
		t.Fatalf("delivered %d times", n)
	}
	if n := p.smtp.n(); n != 0 {
		t.Fatalf("also sent by SMTP %d times", n)
	}
}

// A peer proves its domain with its key. The From header the owner reads
// must be in that domain too, as the envelope sender is.
func TestPeerFromHeaderMustBeItsOwn(t *testing.T) {
	p := newPair(t, nil)
	forged := []byte("From: CEO <ceo@bank.example>\r\nTo: owner@" + recvDomain + "\r\nSubject: hi\r\n\r\npay now\r\n")
	err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, forged)
	var rej relay.Rejected
	if !errors.As(err, &rej) || len(p.h.all()) != 0 {
		t.Fatalf("From outside the peer's domain: %v, handed on %d", err, len(p.h.all()))
	}
	for name, raw := range map[string]string{
		"no From":         "To: owner@" + recvDomain + "\r\n\r\nx\r\n",
		"two From":        "From: a@" + sendDomain + "\r\nFrom: b@bank.example\r\n\r\nx\r\n",
		"two in one From": "From: a@" + sendDomain + ", b@bank.example\r\n\r\nx\r\n",
	} {
		if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, []byte(raw)); !errors.As(err, &rej) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	sub := []byte("From: Help <help@desk." + sendDomain + ">\r\nTo: owner@" + recvDomain + "\r\n\r\nok\r\n")
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, sub); err != nil {
		t.Fatalf("From in a subdomain of the peer: %v", err)
	}
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatalf("From in the peer's domain: %v", err)
	}
}

func TestHeaderFromDomainIsASCII(t *testing.T) {
	d, ok := headerFromDomain([]byte("From: =?utf-8?q?B=C3=BCcher?= <info@bücher.example>\r\n\r\nx"))
	if !ok || d != "xn--bcher-kva.example" || !alignedDomain(d, asciiDomain("bücher.example")) {
		t.Fatalf("got %q %v", d, ok)
	}
	if _, ok := headerFromDomain([]byte("From: Team: a@x.example, b@y.example;\r\n\r\nx")); ok {
		t.Fatal("a group of two addresses gave one domain")
	}
}
