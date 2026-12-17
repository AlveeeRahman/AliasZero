package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/pipe"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// Peer detection end to end. Each test runs two servers built by startNode,
// the way serve builds them, with no ALIASZERO_LINE_PEERS: server A learns
// that b.example runs AliasZero only from the made-up DNS and HTTPS in
// world (the _aliaszero TXT record, the policy file with the Line key and
// the sealing key, and the _aliaszero-line._udp SRV record). The outbox is
// the normal mail path (relay or direct delivery): what reaches it is what
// would leave the server by SMTP.

// lineOf finds the Line sender inside the Sealer that wraps it.
func lineOf(n *node) *line.Sender { return unwrapLine(n.sender) }

func unwrapLine(s relay.Sender) *line.Sender {
	if sl, ok := s.(*pipe.Sealer); ok {
		s = sl.Next
	}
	ls, _ := s.(*line.Sender)
	return ls
}

// quickHandshake makes a node give up on a silent peer in 300 ms instead
// of the 3 s it waits in production.
func quickHandshake(n *node) { lineOf(n).Client.HandshakeTimeout = 300 * time.Millisecond }

// dropUDP reads and drops UDP, like a firewall that drops QUIC.
func dropUDP(t *testing.T) string {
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

// lineReceived is how many messages a node took over Line from the key
// found for a sender through DNS.
func lineReceived(n *node, senderPin string) int {
	return lineOf(n).Stats.Snapshot().Peers["key "+senderPin].Received
}

func mustBeSealed(t *testing.T, m outMail, clear ...string) {
	t.Helper()
	if !pipe.IsSealed(m.raw) {
		t.Fatalf("mail to %s left by the normal path unsealed", m.rcpt)
	}
	for _, c := range clear {
		if bytes.Contains(m.raw, []byte(c)) {
			t.Fatalf("mail to %s shows %q in clear", m.rcpt, c)
		}
	}
}

// openAtB hands what A sent by the normal path to B, as B's MX would, and
// returns what B passed on.
func openAtB(ctx context.Context, t *testing.T, b *node, sent []outMail) {
	t.Helper()
	for _, m := range sent {
		if _, err := b.inbound.Handle(ctx, m.from, m.rcpt, m.raw); err != nil {
			t.Fatalf("B refused the sealed mail to %s: %v", m.rcpt, err)
		}
	}
}

// 1. A finds b.example only through DNS: the TXT record and policy give the
// Line key and sealing key (internal encryption A), the SRV record gives the
// listener. The mail goes over Line, the outbox sees nothing, and B takes it
// only because a.example publishes the key A connected with.
//
// The mail is sealed (part B) to the sealing key b.example publishes, then
// carried over Line, which is TLS 1.3 with a post-quantum key exchange to
// the key the policy names (part A). B opens the envelope before its relay.
func TestPeerFoundOnlyThroughDNSGoesOverLine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := twoNodes(ctx, t, "prefer")

	if n := len(lineOf(a).Peers); n != 0 {
		t.Fatalf("A has %d static Line peers, the test needs none", n)
	}
	tr, err := a.pr.res.Lookup(ctx, "b.example")
	if err != nil {
		t.Fatal(err)
	}
	if tr.Source != pipe.SourcePolicy || tr.Pin != b.pr.id.Pin || tr.Seal == nil {
		t.Fatalf("A's trust for b.example: source %s, pin match %v, sealing key %v", tr.Source, tr.Pin == b.pr.id.Pin, tr.Seal != nil)
	}

	// The policy's pq-key pins B's Line handshake too, so A asks only for
	// ALPN2 and B proves itself with its ML-DSA-65 certificate.
	if peer, ok := a.pr.lineDiscover()(ctx, "b.example"); !ok || peer.PQPin == "" || peer.PQPin != b.pr.id.PQPin {
		t.Fatalf("A's Line peer for b.example has ML-DSA pin %q, want %q", peer.PQPin, b.pr.id.PQPin)
	}

	const marker = "dns-found-peer-body-3318"
	if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("Found by DNS", marker)); err != nil {
		t.Fatal(err)
	}
	if n := len(a.out.all()); n != 0 {
		t.Fatalf("%d mails left A by the normal path, want 0", n)
	}
	got := firstTo(t, b.out.all(), "desk-staff@inbox.example")
	if !bytes.Contains(got.raw, []byte(marker)) {
		t.Fatal("B passed on the wrong mail")
	}
	st := lineOf(a).Stats.Snapshot()
	if p := st.Peers["b.example"]; p.Delivered != 1 || len(p.Fallbacks) != 0 || p.NotAdvertised != 0 {
		t.Fatalf("A's Line counts for b.example: %+v", p)
	}
	if n := lineReceived(b, a.pr.id.Pin); n != 1 {
		t.Fatalf("B took %d messages from the key a.example publishes, want 1", n)
	}
	if c := a.pr.stats.Snapshot(); c["sealed"] != 1 || c["plain_no_key"] != 0 {
		t.Fatalf("A did not seal the Line delivery: %v", c)
	}
	if c := b.pr.stats.Snapshot(); c["opened"] != 1 {
		t.Fatalf("B did not open a sealed envelope: %v", c)
	}
}

// 2. A receiver that publishes neither the TXT record nor the SRV record is
// not an AliasZero peer. The mail takes the normal path byte for byte as
// with Line off (2.0's default), is not sealed, and counts as "not a Line
// peer", not as a fallback.
func TestNonAliasZeroReceiverUsesNormalPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, _ := twoNodes(ctx, t, "prefer")
	off, _ := twoNodes(ctx, t, "off")

	raw := mailFor("Plain one", "plain-body-6620")
	for _, n := range []*node{a, off} {
		if err := n.sender.Send(ctx, "support@a.example", "someone@c.example", raw); err != nil {
			t.Fatal(err)
		}
		sent := n.out.all()
		if len(sent) != 1 || sent[0].rcpt != "someone@c.example" || !bytes.Equal(sent[0].raw, raw) {
			t.Fatalf("normal path changed the mail or sent %d", len(sent))
		}
		if c := n.pr.stats.Snapshot(); c["plain_no_key"] != 1 || c["sealed"] != 0 {
			t.Fatalf("pipe counts %v", c)
		}
	}
	st := lineOf(a).Stats.Snapshot()
	if st.NotLinePeer != 1 || len(st.Peers) != 0 {
		t.Fatalf("Line counts %+v", st)
	}
}

// 2b. A receiver that runs AliasZero with the pipe but no Line listener (TXT
// and policy, no SRV): the mail takes the normal path sealed, and it is not
// counted as a fallback.
func TestPipeOnlyPeerGetsSealedNormalPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b, w := twoNodesWorld(ctx, t, "prefer")
	delete(w.line, "b.example")

	if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("No Line here", "no-srv-body-2290")); err != nil {
		t.Fatal(err)
	}
	sent := a.out.all()
	if len(sent) != 1 {
		t.Fatalf("A sent %d", len(sent))
	}
	mustBeSealed(t, sent[0], "no-srv-body-2290", "No Line here")
	p := lineOf(a).Stats.Snapshot().Peers["b.example"]
	if p.NotAdvertised != 1 || len(p.Fallbacks) != 0 || p.FallbackRate() != 0 {
		t.Fatalf("A's Line counts for b.example: %+v", p)
	}
	openAtB(ctx, t, b, sent)
	if got := firstTo(t, b.out.all(), "desk-staff@inbox.example"); !bytes.Contains(got.raw, []byte("no-srv-body-2290")) {
		t.Fatal("B did not open the mail")
	}
}

// 3. b.example advertises Line but its UDP port drops packets or is closed.
// A falls back to the normal path, sealed because it trusts b.example's
// sealing key, the next message skips Line during the cooldown, and each
// message leaves exactly once and opens at B exactly once.
func TestLineUnreachablePeerFallsBackSealed(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr func(t *testing.T) string
		want []string
	}{
		{"timeout", dropUDP, []string{line.ReasonUDPTimeout}},
		// A closed port on loopback may answer with ICMP port
		// unreachable or say nothing, depending on the kernel.
		{"unreachable", freeUDP, []string{line.ReasonUDPUnreachable, line.ReasonUDPTimeout}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a, b, w := twoNodesWorld(ctx, t, "prefer")
			w.line["b.example"] = tc.addr(t)
			quickHandshake(a)

			if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("First try", "first-body-4471")); err != nil {
				t.Fatalf("fallback was not taken: %v", err)
			}
			p := lineOf(a).Stats.Snapshot().Peers["b.example"]
			reason := ""
			for r := range p.Fallbacks {
				reason = r
			}
			if len(p.Fallbacks) != 1 || !contains(tc.want, reason) {
				t.Fatalf("fallbacks %v, want one of %v", p.Fallbacks, tc.want)
			}

			start := time.Now()
			if _, err := a.inbound.Handle(ctx, "casey@customer.example", "team@a.example", mailFor("Second try", "second-body-4472")); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > time.Second {
				t.Fatalf("second message waited %v, the cooldown should skip Line", took)
			}
			p = lineOf(a).Stats.Snapshot().Peers["b.example"]
			if p.Fallbacks[line.ReasonUDPCooldown] != 1 || p.Delivered != 0 {
				t.Fatalf("after the cooldown message: %+v", p)
			}

			sent := a.out.all()
			if len(sent) != 2 {
				t.Fatalf("A sent %d mails by the normal path, want 2 (none lost, none twice)", len(sent))
			}
			mustBeSealed(t, firstTo(t, sent, "desk@b.example"), "first-body-4471", "First try", "casey@customer.example")
			mustBeSealed(t, firstTo(t, sent, "help@b.example"), "second-body-4472", "Second try", "casey@customer.example")
			if lineReceived(b, a.pr.id.Pin) != 0 || len(b.out.all()) != 0 {
				t.Fatal("B got mail over Line from an unreachable port")
			}

			openAtB(ctx, t, b, sent)
			out := b.out.all()
			if len(out) != 2 {
				t.Fatalf("B passed on %d, want 2", len(out))
			}
			if !bytes.Contains(firstTo(t, out, "desk-staff@inbox.example").raw, []byte("first-body-4471")) ||
				!bytes.Contains(firstTo(t, out, "help-staff@inbox.example").raw, []byte("second-body-4472")) {
				t.Fatal("B passed on the wrong mail")
			}
		})
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// recorder is a Line handler that keeps whatever reaches it.
type recorder struct {
	mu  sync.Mutex
	got [][]byte
}

func (r *recorder) Handle(_ context.Context, _, _ string, raw []byte) (relay.Result, error) {
	r.mu.Lock()
	r.got = append(r.got, append([]byte(nil), raw...))
	r.mu.Unlock()
	return relay.Forwarded, nil
}

func (r *recorder) n() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.got)
}

// impostor runs a Line listener with its own key that takes anything.
func impostor(ctx context.Context, t *testing.T) (string, *recorder) {
	t.Helper()
	id, err := line.GenerateKeyFile(filepath.Join(t.TempDir(), "other.key"))
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	srv := &line.Server{
		Identity: id, Domain: "b.example", Handler: rec, RequirePQ: true, Stats: &line.Stats{},
		Log:      slog.New(slog.DiscardHandler),
		Discover: func(context.Context, string, string) bool { return true },
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go srv.Serve(ctx, pc)
	return pc.LocalAddr().String(), rec
}

// 4. The key does not match. Nothing is delivered over Line, and no mail
// leaves in clear where the sender's rules forbid it.
func TestWrongLineKeyNeverLeaksPlaintext(t *testing.T) {
	// b.example's SRV record leads to a listener whose key is not the one
	// its policy publishes (a takeover of the address, or a wrong setup).
	// A refuses the handshake and sends the mail sealed by the normal path.
	t.Run("listener key is not the published one", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a, b, w := twoNodesWorld(ctx, t, "prefer")
		addr, rec := impostor(ctx, t)
		w.line["b.example"] = addr

		if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("Wrong key", "mismatch-body-one")); err != nil {
			t.Fatal(err)
		}
		if rec.n() != 0 {
			t.Fatal("the listener with the wrong key got the mail")
		}
		if p := lineOf(a).Stats.Snapshot().Peers["b.example"]; p.Fallbacks[line.ReasonHandshake] != 1 || p.Delivered != 0 {
			t.Fatalf("A's Line counts: %+v", p)
		}
		sent := a.out.all()
		if len(sent) != 1 {
			t.Fatalf("A sent %d", len(sent))
		}
		mustBeSealed(t, sent[0], "mismatch-body-one", "Wrong key", "casey@customer.example")
		openAtB(ctx, t, b, sent)
	})

	// A pins b.example by hand to a key b.example does not use. The pin
	// wins, so the published sealing key (signed by the other key) is not
	// trusted either. With ALIASZERO_LINE_FALLBACK=protected and no MTA-STS
	// enforce or DANE for b.example, the mail waits: nothing leaves.
	t.Run("hand pin disagrees and no sealing key", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		other, err := line.GenerateKeyFile(filepath.Join(t.TempDir(), "other.key"))
		if err != nil {
			t.Fatal(err)
		}
		w := &world{dirs: map[string]string{}, line: map[string]string{}}
		a := startNode(ctx, t, w, "a.example", "prefer",
			`ALIASZERO_ALIASES=support@a.example`,
			`ALIASZERO_ALIAS_INBOXES=support@a.example=desk@b.example`,
			"ALIASZERO_LINE_PEERS=b.example="+other.Pin)
		b := startNode(ctx, t, w, "b.example", "prefer",
			`ALIASZERO_ALIASES=desk@b.example`,
			`ALIASZERO_ALIAS_INBOXES=desk@b.example=desk-staff@inbox.example`)
		tr, err := a.pr.res.Lookup(ctx, "b.example")
		if err != nil || tr.Seal != nil || tr.Source != pipe.SourcePinned {
			t.Fatalf("A trusts %+v, %v", tr, err)
		}
		// The MX check (MTA-STS enforce or DANE) would ask real DNS. It is
		// replaced by its answer for b.example, which has neither; the
		// sealing-key half of the guard is the one serve builds.
		lineOf(a).Guard = pipe.Guard(a.pr.res, func(context.Context, string) (string, error) {
			return "", errors.New("no MTA-STS enforce, no DANE")
		})

		_, err = a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("Held one", "held-body-9013"))
		var rej relay.Rejected
		if err == nil || errors.As(err, &rej) {
			t.Fatalf("want a temporary failure so the mail is tried again, got %v", err)
		}
		if n := len(a.out.all()); n != 0 {
			t.Fatalf("%d mails left in clear", n)
		}
		if len(b.out.all()) != 0 || lineReceived(b, a.pr.id.Pin) != 0 {
			t.Fatal("B got the mail over Line with the wrong pin")
		}
		// With no trusted sealing key the Sealer hands the mail on as it is
		// (plain_no_key), and Line's guard holds it. The outbox check above
		// is what proves nothing left in clear.
		if c := a.pr.stats.Snapshot(); c["sealed"] != 0 || c["plain_no_key"] != 1 {
			t.Fatalf("pipe counts %v", c)
		}
	})

	// B does not take A's key: its lookup of a.example fails for a moment,
	// or it finds another key. Nothing reached B's relay, so A falls back,
	// sealed, instead of turning the refusal into a bounce that loses the
	// mail.
	for _, tc := range []struct {
		name   string
		break_ func(b *node, w *world)
	}{
		{"receiver lookup fails", func(b *node, w *world) {
			b.pr.res.LookupTXT = func(ctx context.Context, name string) ([]string, error) {
				if name == pipe.SignalName("a.example") {
					return nil, &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
				}
				return w.txt(ctx, name)
			}
		}},
		{"receiver has another key for the sender", func(b *node, _ *world) {
			b.pr.res.Pinned["a.example"] = b.pr.id.Pin
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a, b, w := twoNodesWorld(ctx, t, "prefer")
			tc.break_(b, w)

			if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", mailFor("Refused key", "refused-key-body-7704")); err != nil {
				t.Fatalf("mail was not passed on: %v", err)
			}
			if len(b.out.all()) != 0 || lineReceived(b, a.pr.id.Pin) != 0 {
				t.Fatal("B took the mail over Line from a key it does not trust")
			}
			if p := lineOf(a).Stats.Snapshot().Peers["b.example"]; p.Fallbacks[line.ReasonHandshake] != 1 || p.Delivered != 0 || p.Failed != 0 {
				t.Fatalf("A's Line counts: %+v", p)
			}
			sent := a.out.all()
			if len(sent) != 1 {
				t.Fatalf("A sent %d", len(sent))
			}
			mustBeSealed(t, sent[0], "refused-key-body-7704", "Refused key", "casey@customer.example")
		})
	}
}

// 5. With ALIASZERO_LINE=require, mail to a peer found through DNS never
// takes the normal path. It fails as temporary, so the sending side keeps
// it and tries again, and it goes over Line once the path is back. Mail to
// a domain that is not a peer still takes the normal path.
func TestLineRequireNeverFallsBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b, w := twoNodesWorld(ctx, t, "require")
	realAddr := w.line["b.example"]
	w.line["b.example"] = dropUDP(t)
	quickHandshake(a)

	msg := mailFor("Must use Line", "require-body-5150")
	for i := range 2 {
		_, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", msg)
		var rej relay.Rejected
		if err == nil || !strings.Contains(err.Error(), line.ErrLineRequired.Error()) || errors.As(err, &rej) {
			t.Fatalf("try %d: want a temporary ErrLineRequired, got %v", i+1, err)
		}
	}
	if n := len(a.out.all()); n != 0 {
		t.Fatalf("%d mails took the normal path in require mode", n)
	}
	if p := lineOf(a).Stats.Snapshot().Peers["b.example"]; p.Failed != 2 || len(p.Fallbacks) != 0 {
		t.Fatalf("A's Line counts: %+v", p)
	}

	// A receiver that refuses the key does not make require fall back.
	b.pr.res.Pinned["a.example"] = b.pr.id.Pin
	w.line["b.example"] = realAddr
	// Past the cooldown and past the 10 minutes an SRV answer is kept.
	later := time.Now().Add(15 * time.Minute)
	lineOf(a).Discovery.Now = func() time.Time { return later }
	lineOf(a).Now = func() time.Time { return later }
	if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", msg); err == nil || !strings.Contains(err.Error(), line.ErrLineRequired.Error()) {
		t.Fatalf("refused key in require mode: %v", err)
	}
	if p := lineOf(a).Stats.Snapshot().Peers["b.example"]; p.Failed != 3 || len(p.Fallbacks) != 0 {
		t.Fatalf("A's Line counts after the refused key: %+v", p)
	}
	if n := len(a.out.all()); n != 0 {
		t.Fatalf("%d mails took the normal path in require mode", n)
	}

	// The path is back: the same mail, tried again, goes over Line once.
	delete(b.pr.res.Pinned, "a.example")
	b.pr.res.Forget("a.example")
	if _, err := a.inbound.Handle(ctx, "casey@customer.example", "support@a.example", msg); err != nil {
		t.Fatalf("retry over Line: %v", err)
	}
	out := b.out.all()
	if len(out) != 1 || !bytes.Contains(out[0].raw, []byte("require-body-5150")) || len(a.out.all()) != 0 {
		t.Fatalf("B passed on %d, A sent %d by the normal path", len(out), len(a.out.all()))
	}

	// Require is only for peers. Other mail is not held.
	if err := a.sender.Send(ctx, "support@a.example", "someone@c.example", mailFor("Not a peer", "c-body")); err != nil {
		t.Fatal(err)
	}
	if sent := a.out.all(); len(sent) != 1 || sent[0].rcpt != "someone@c.example" || pipe.IsSealed(sent[0].raw) {
		t.Fatalf("mail to a non-peer in require mode: %d sent", len(sent))
	}
	if !strings.Contains(string(firstTo(t, a.out.all(), "someone@c.example").raw), "c-body") {
		t.Fatal("wrong mail")
	}
}

// With Line on by default the key is made on first start, readable only by
// its owner, and a key that can't be made turns Line off instead of
// stopping serve.
func TestDefaultLineMakesItsKeyOrTurnsOff(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{Line: "prefer", Pipe: true, LineAuto: true, LineKey: filepath.Join(dir, "line.key")}
	got := autoLine(cfg, log)
	if got.Line != "prefer" || !got.Pipe {
		t.Fatalf("Line turned off: %+v", got.Line)
	}
	fi, err := os.Stat(cfg.LineKey)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key not made with mode 600: %v %v", err, fi)
	}
	if _, err := line.LoadKeyFile(cfg.LineKey); err != nil {
		t.Fatal(err)
	}

	blocked := filepath.Join(dir, "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.LineKey = filepath.Join(blocked, "line.key")
	if got := autoLine(cfg, log); got.Line != "off" || got.Pipe {
		t.Fatalf("an unmakeable key must turn Line off, got %q %v", got.Line, got.Pipe)
	}
}
