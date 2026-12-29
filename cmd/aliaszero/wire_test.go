package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/pipe"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// These tests run two AliasZero servers in one process, built by wireMail,
// the same function serve uses. Each base sender stands in for the SMTP relay
// (Resend) or direct delivery: what it receives is exactly what would leave
// the server.

type outMail struct {
	from, rcpt string
	raw        []byte
}

// outbox is the base sender. hold, when set, makes a send to that recipient
// wait until release is closed.
type outbox struct {
	mu      sync.Mutex
	got     []outMail
	hold    string
	release chan struct{}
	arrived chan string
}

func (o *outbox) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	if o.arrived != nil {
		o.arrived <- rcpt
	}
	if o.hold != "" && rcpt == o.hold {
		select {
		case <-o.release:
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Second):
			return fmt.Errorf("held message never released")
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.got = append(o.got, outMail{from, rcpt, append([]byte(nil), raw...)})
	return nil
}

func (o *outbox) all() []outMail {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]outMail(nil), o.got...)
}

// world is the made-up DNS and HTTPS that both servers see: each domain's
// _aliaszero TXT record and policy file, written by the servers themselves.
type world struct {
	dirs map[string]string // domain -> pipe dir
	line map[string]string // domain -> Line UDP address
}

func (w *world) txt(_ context.Context, name string) ([]string, error) {
	for d, dir := range w.dirs {
		if name == pipe.SignalName(d) {
			b, err := os.ReadFile(pipePolicyFile(dir, d))
			if err != nil {
				return nil, err
			}
			return []string{pipe.Signal(b)}, nil
		}
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (w *world) fetch(_ context.Context, domain string) ([]byte, error) {
	if dir, ok := w.dirs[domain]; ok {
		return os.ReadFile(pipePolicyFile(dir, domain))
	}
	return nil, fmt.Errorf("no policy for %s", domain)
}

func (w *world) LookupSRV(_ context.Context, _, _, name string) (string, []*net.SRV, error) {
	for d, a := range w.line {
		if strings.HasSuffix(strings.TrimSuffix(name, "."), d) {
			host, port, _ := net.SplitHostPort(a)
			p, _ := strconv.Atoi(port)
			return "", []*net.SRV{{Target: host, Port: uint16(p), Priority: 1}}, nil
		}
	}
	return "", nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

type node struct {
	domain  string
	inbound pipe.Handler
	out     *outbox
	pr      *pipeRun
	sender  relay.Sender
}

func freeUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := pc.LocalAddr().String()
	pc.Close()
	return a
}

// startNode builds one server the way serve does: pipeStart, then wireMail
// around the outbox, then the Line listener.
func startNode(ctx context.Context, t *testing.T, w *world, domain, lineMode string, extra ...string) *node {
	t.Helper()
	dir := t.TempDir()
	if _, err := line.GenerateKeyFile(filepath.Join(dir, "line.key")); err != nil {
		t.Fatal(err)
	}
	env := append([]string{
		"ALIASZERO_DOMAIN=" + domain,
		"ALIASZERO_SMTP_HOST=smtp.example.net",
		"ALIASZERO_PIPE=on",
		"ALIASZERO_PIPE_DIR=" + filepath.Join(dir, "pipe"),
		"ALIASZERO_PIPE_RESOLVER=127.0.0.1:1",
		"ALIASZERO_LINE_KEY=" + filepath.Join(dir, "line.key"),
		"ALIASZERO_LINE=" + lineMode,
	}, extra...)
	if lineMode != "off" {
		addr := freeUDP(t)
		w.line[domain] = addr
		env = append(env, "ALIASZERO_LINE_LISTEN="+addr)
	}
	cfg, err := loadConfig(writeEnv(t, dir, env...))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	pr, err := pipeStart(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	w.dirs[domain] = cfg.PipeDir
	// Part A: keys are found only through the published TXT record and
	// policy file. DANE is off because this machine has no DNSSEC resolver.
	pr.res.LookupTXT, pr.res.Fetch, pr.res.DANE = w.txt, w.fetch, nil

	key, _, err := seal.LoadOrCreateKeyFile(filepath.Join(dir, "aliaszero.key"))
	if err != nil {
		t.Fatal(err)
	}
	sl, _ := seal.New(key)
	st, err := store.Open(cfg.DBPath, sl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	out := &outbox{}
	wm, err := wireMail(cfg, st, nil, pr, out, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	if ls := unwrapLine(wm.out); ls != nil {
		ls.Discovery.Resolver = w
	}
	wm.line.start(ctx, cfg, wm.inbound, pr.lineAccept(), log)
	if wm.line != nil {
		// The status writer writes into dir as ctx ends. Cleanups run last
		// in, first out, so this wait comes before t.TempDir removes dir.
		t.Cleanup(func() {
			wctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			wm.line.wait(wctx)
			if wctx.Err() != nil {
				t.Error("the Line status writer did not stop")
			}
		})
	}
	return &node{domain: domain, inbound: wm.inbound, out: out, pr: pr, sender: wm.out}
}

const outsideMail = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example; spf=pass smtp.mailfrom=customer.example; dmarc=pass header.from=customer.example\r\n" +
	"From: Casey <casey@customer.example>\r\nTo: support@a.example\r\nSubject: %s\r\n" +
	"Message-ID: <%s@customer.example>\r\nDate: Wed, 16 Dec 2026 23:00:00 +0000\r\n\r\n%s\r\n"

func mailFor(subject, body string) []byte {
	return []byte(fmt.Sprintf(outsideMail, subject, strings.ReplaceAll(subject, " ", "-"), body))
}

func twoNodes(ctx context.Context, t *testing.T, lineMode string) (*node, *node) {
	t.Helper()
	a, b, _ := twoNodesWorld(ctx, t, lineMode)
	return a, b
}

// twoNodesWorld is twoNodes that also returns the made-up DNS and HTTPS
// both servers see, so a test can change what one of them publishes.
func twoNodesWorld(ctx context.Context, t *testing.T, lineMode string) (*node, *node, *world) {
	t.Helper()
	w := &world{dirs: map[string]string{}, line: map[string]string{}}
	a := startNode(ctx, t, w, "a.example", lineMode,
		`ALIASZERO_ALIASES=support@a.example;team@a.example`,
		`ALIASZERO_ALIAS_INBOXES=support@a.example=desk@b.example; team@a.example=help@b.example`)
	b := startNode(ctx, t, w, "b.example", lineMode,
		`ALIASZERO_ALIASES=desk@b.example;help@b.example`,
		`ALIASZERO_ALIAS_INBOXES=desk@b.example=desk-staff@inbox.example; help@b.example=help-staff@inbox.example`)
	return a, b, w
}

func firstTo(t *testing.T, ms []outMail, rcpt string) outMail {
	t.Helper()
	for _, m := range ms {
		if m.rcpt == rcpt {
			return m
		}
	}
	t.Fatalf("no mail to %s in %d sent", rcpt, len(ms))
	return outMail{}
}

// Internal encryption, parts A and B, with Line off: server A finds B's
// sealing key only through B's published TXT record and policy file (A),
// seals the mail (B), and hands it to its outgoing sender. B opens it and
// delivers it. Nothing readable leaves A.
func TestSealedEnvelopeBetweenTwoServers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := twoNodes(ctx, t, "off")

	const marker = "body-only-b-should-read-7731"
	if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("Order 4417", marker)); err != nil {
		t.Fatal(err)
	}
	sent := firstTo(t, a.out.all(), "desk@b.example")
	if !pipe.IsSealed(sent.raw) {
		t.Fatal("mail to a domain that publishes a sealing key left server A unsealed")
	}
	for _, leak := range []string{marker, "Order 4417", "casey@customer.example"} {
		if bytes.Contains(sent.raw, []byte(leak)) {
			t.Fatalf("sealed mail still shows %q in clear", leak)
		}
	}
	if a.pr.stats.Snapshot()["sealed"] != 1 {
		t.Fatalf("A counts %v", a.pr.stats.Snapshot())
	}

	// A changed bit must be refused, never passed on.
	bad := append([]byte(nil), sent.raw...)
	i := bytes.LastIndex(bad, []byte("\r\n\r\n")) + 40
	if bad[i] == 'A' {
		bad[i] = 'B'
	} else {
		bad[i] = 'A'
	}
	if _, err := b.inbound.Handle(ctx, sent.from, sent.rcpt, bad); err == nil {
		t.Fatal("B took a sealed mail that was changed on the way")
	}

	if _, err := b.inbound.Handle(ctx, sent.from, sent.rcpt, sent.raw); err != nil {
		t.Fatalf("B refused the sealed mail: %v", err)
	}
	got := firstTo(t, b.out.all(), "desk-staff@inbox.example")
	if pipe.IsSealed(got.raw) || !bytes.Contains(got.raw, []byte(marker)) {
		t.Fatal("B did not open the mail and pass it on")
	}
	if c := b.pr.stats.Snapshot(); c["opened"] != 1 || c["refused"] != 1 {
		t.Fatalf("B counts %v", c)
	}

	// A domain that publishes nothing gets plain mail, as before.
	if err := a.sender.Send(ctx, "support@a.example", "someone@c.example", mailFor("Plain", "plain-body")); err != nil {
		t.Fatal(err)
	}
	if pipe.IsSealed(firstTo(t, a.out.all(), "someone@c.example").raw) {
		t.Fatal("mail to a domain without a sealing key was sealed")
	}
}

// Line (QUIC) between two servers that know each other only through their
// published policies: the mail goes over Line, not through A's outgoing
// sender, and B delivers it.
func TestLineCarriesMailBetweenTwoServers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := twoNodes(ctx, t, "prefer")

	const marker = "line-body-5520"
	if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("Over Line", marker)); err != nil {
		t.Fatal(err)
	}
	if n := len(a.out.all()); n != 0 {
		t.Fatalf("%d mails left A by SMTP instead of Line", n)
	}
	got := firstTo(t, b.out.all(), "desk-staff@inbox.example")
	if !bytes.Contains(got.raw, []byte(marker)) {
		t.Fatal("B passed on the wrong mail")
	}
	st := unwrapLine(a.sender).Stats.Snapshot().Peers["b.example"]
	if st.Delivered != 1 || len(st.Fallbacks) != 0 {
		t.Fatalf("Line counts for b.example: %+v", st)
	}
}

// Head-of-line blocking: while B is still busy with one message, a second
// message from A over the same Line connection gets through. Each message
// has its own QUIC stream, so one slow message holds up no other.
func TestLineHasNoHeadOfLineBlocking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := twoNodes(ctx, t, "prefer")
	b.out.hold = "desk-staff@inbox.example"
	b.out.release = make(chan struct{})
	b.out.arrived = make(chan string, 4)
	var once sync.Once
	release := func() { once.Do(func() { close(b.out.release) }) }
	defer release()

	first := make(chan error, 1)
	go func() {
		_, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("Slow one", "slow-body"))
		first <- err
	}()
	select {
	case r := <-b.out.arrived:
		if r != "desk-staff@inbox.example" {
			t.Fatalf("first arrival was %s", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first message never reached B")
	}

	ctx2, cancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel2()
	if _, err := a.inbound.Handle(ctx2, "casey@customer.example", "team@a.example", mailFor("Quick one", "quick-body")); err != nil {
		t.Fatalf("second message was held up behind the first: %v", err)
	}
	if got := firstTo(t, b.out.all(), "help-staff@inbox.example"); !bytes.Contains(got.raw, []byte("quick-body")) {
		t.Fatal("wrong second message")
	}
	if len(b.out.all()) != 1 {
		t.Fatal("first message finished before it was released")
	}

	release()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if n := len(b.out.all()); n != 2 || len(a.out.all()) != 0 {
		t.Fatalf("B delivered %d, A sent %d by SMTP", n, len(a.out.all()))
	}
}
