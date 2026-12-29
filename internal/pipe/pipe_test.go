package pipe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"golang.org/x/net/dns/dnsmessage"
)

var t0 = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

func lineKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sealKey(t *testing.T, now time.Time) *SealKey {
	t.Helper()
	k, err := NewSealKey(now)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const innerMsg = "From: Sam <sam@a.example>\r\nTo: you@b.example\r\nSubject: hello\r\nMessage-ID: <1@a.example>\r\n\r\nhi there\r\n"

func TestPolicyRoundTrip(t *testing.T) {
	lk := lineKey(t)
	sk := sealKey(t, t0)
	p := NewPolicy("a.example", lk, []*SealPublic{sk.Public}, DefaultMaxAge)
	b := p.Marshal()
	q, err := ParsePolicy(b)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, b)
	}
	if q.Domain != "a.example" || q.LinePin() != p.LinePin() || q.MaxAge != DefaultMaxAge {
		t.Fatalf("round trip changed the policy: %+v", q)
	}
	if got := q.SealKeyAt(t0); got == nil || got.ID() != sk.Public.ID() {
		t.Fatalf("seal key not found")
	}
	if q.SealKeyAt(t0.Add(SealKeyLife+time.Hour)) != nil {
		t.Fatal("expired seal key still offered")
	}
	id, ok := ParseSignal(Signal(b))
	if !ok || id != policyID(b) {
		t.Fatalf("signal %q does not parse back", Signal(b))
	}
	if _, ok := ParseSignal("v=spf1 -all"); ok {
		t.Fatal("an SPF record parsed as a signal")
	}
}

func TestPolicyTamper(t *testing.T) {
	sk := sealKey(t, t0)
	b := NewPolicy("a.example", lineKey(t), []*SealPublic{sk.Public}, DefaultMaxAge).Marshal()

	// Swap in another sealing key without the Line key's signature.
	other := sealKey(t, t0)
	bad := bytes.Replace(b, []byte(b64(sk.Public.Raw)), []byte(b64(other.Public.Raw)), 1)
	if _, err := ParsePolicy(bad); err == nil {
		t.Fatal("a seal key swapped without a new signature was accepted")
	}
	// The same policy moved to another domain.
	moved := bytes.Replace(b, []byte("domain: a.example"), []byte("domain: c.example"), 1)
	if bytes.Equal(moved, b) {
		t.Fatalf("test did not change the domain line:\n%s", b)
	}
	if _, err := ParsePolicy(moved); err == nil {
		t.Fatal("a policy moved to another domain kept its signatures")
	}
	if _, err := ParsePolicy(bytes.Repeat([]byte("x"), MaxPolicySize+1)); err == nil {
		t.Fatal("an oversized policy was accepted")
	}
}

func TestSealOpen(t *testing.T) {
	sk := sealKey(t, t0)
	lk := lineKey(t)
	sealed, err := Seal(sk.Public, "sam@a.example", "you@b.example", []byte(innerMsg), lk, t0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("hi there")) || bytes.Contains(sealed, []byte("hello")) {
		t.Fatal("subject or body visible in the sealed message")
	}
	if !IsSealed(sealed) || IsSealed([]byte(innerMsg)) {
		t.Fatal("IsSealed is wrong")
	}
	if OuterFrom(sealed) != "sam@a.example" {
		t.Fatalf("outer From = %q", OuterFrom(sealed))
	}
	in, err := Open([]*SealKey{sk}, "you@b.example", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(in.Raw) != innerMsg || in.From != "sam@a.example" || !in.Sent.Equal(t0) {
		t.Fatalf("opened %+v", in)
	}
	if !in.Signed() || !in.VerifiedBy(lk.Public().(ed25519.PublicKey)) {
		t.Fatal("signature does not verify")
	}
	if in.VerifiedBy(lineKey(t).Public().(ed25519.PublicKey)) {
		t.Fatal("signature verified with the wrong key")
	}

	// Another recipient at the same domain, another domain, another key.
	if _, err := Open([]*SealKey{sk}, "other@b.example", sealed); !errors.Is(err, ErrOpen) {
		t.Fatalf("other recipient: %v", err)
	}
	if _, err := Open([]*SealKey{sk}, "you@c.example", sealed); !errors.Is(err, ErrOpen) {
		t.Fatalf("other domain: %v", err)
	}
	if _, err := Open([]*SealKey{sealKey(t, t0)}, "you@b.example", sealed); !errors.Is(err, ErrNoKey) {
		t.Fatalf("other key: %v", err)
	}

	// One changed byte anywhere in the sealed part fails the whole message.
	env := sealedEnvelope(t, sealed)
	for _, i := range []int{1, 5, 12, len(env) / 2, len(env) - 1} {
		c := bytes.Clone(env)
		c[i] ^= 1
		if _, err := openEnvelope([]*SealKey{sk}, "you@b.example", c); err == nil {
			t.Fatalf("changed byte %d still opened", i)
		}
	}
}

func sealedEnvelope(t *testing.T, sealed []byte) []byte {
	t.Helper()
	i := bytes.Index(sealed, []byte("\r\n\r\n"))
	var env []byte
	for _, ln := range strings.Split(string(sealed[i+4:]), "\r\n") {
		env = append(env, ln...)
	}
	b, err := decodeB64(string(env))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeysFiles(t *testing.T) {
	ks := Keys{Dir: filepath.Join(t.TempDir(), "pipe")}
	old := sealKey(t, t0.Add(-200*24*time.Hour))
	cur := sealKey(t, t0)
	for _, k := range []*SealKey{old, cur} {
		if err := ks.Add(k); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ks.Load()
	if err != nil || len(got) != 2 || got[0].Public.ID() != cur.Public.ID() {
		t.Fatalf("load: %v %d", err, len(got))
	}
	if p := Published(got, t0); len(p) != 1 || p[0].ID() != cur.Public.ID() {
		t.Fatalf("published %d keys", len(p))
	}
	gone, err := ks.Prune(t0)
	if err != nil || len(gone) != 1 || gone[0] != old.Public.ID() {
		t.Fatalf("prune: %v %v", err, gone)
	}
	if err := os.Chmod(ks.fileName(cur.Public.ID()), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Load(); err == nil {
		t.Fatal("a key file others can read was loaded")
	}
}

// fakeDNS answers TLSA queries over UDP with the given records.
func fakeDNS(t *testing.T, ad bool, rcode dnsmessage.RCode, rdata ...[]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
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
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, AuthenticData: ad, RCode: rcode, RecursionAvailable: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			answers := rdata
			if q.Type == dnsmessage.TypeSRV {
				// The Line SRV record of any domain points at line.<domain>:7443.
				target := strings.TrimPrefix(q.Name.String(), "_"+srvService+"._"+srvProto+".")
				tn, _ := dnsmessage.NewName("line." + target)
				b.SRVResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET, TTL: 300},
					dnsmessage.SRVResource{Priority: 10, Port: 7443, Target: tn})
				answers = nil
			}
			for _, d := range answers {
				b.UnknownResource(dnsmessage.ResourceHeader{Name: q.Name, Type: typeTLSA, Class: dnsmessage.ClassINET, TTL: 300},
					dnsmessage.UnknownResource{Type: typeTLSA, Data: d})
			}
			out, err := b.Finish()
			if err != nil {
				continue
			}
			pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func decodeB64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func tlsaData(t *testing.T, pin string) []byte {
	t.Helper()
	raw, err := decodeB64(strings.TrimPrefix(pin, "sha256/"))
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{3, 1, 1}, raw...)
}

func TestDANE(t *testing.T) {
	pin := PinOfKey(lineKey(t).Public().(ed25519.PublicKey))
	name := TLSAName("line.a.example", 7443)
	if name != "_7443._udp.line.a.example." {
		t.Fatalf("TLSA name %q", name)
	}
	if r := TLSARecord(pin); !strings.HasPrefix(r, "3 1 1 ") || len(r) != 6+64 {
		t.Fatalf("TLSA record %q", r)
	}
	ctx := context.Background()

	d := &DNSSEC{Server: fakeDNS(t, true, dnsmessage.RCodeSuccess, tlsaData(t, pin), []byte{2, 0, 1, 9})}
	got, err := d.Pins(ctx, name)
	if err != nil || len(got) != 1 || got[0] != pin {
		t.Fatalf("validated: %v %v", got, err)
	}
	d = &DNSSEC{Server: fakeDNS(t, false, dnsmessage.RCodeSuccess, tlsaData(t, pin))}
	if _, err := d.Pins(ctx, name); !errors.Is(err, ErrInsecure) {
		t.Fatalf("no AD bit: %v", err)
	}
	d = &DNSSEC{Server: fakeDNS(t, true, dnsmessage.RCodeNameError)}
	if got, err := d.Pins(ctx, name); err != nil || len(got) != 0 {
		t.Fatalf("validated NXDOMAIN: %v %v", got, err)
	}
}

func TestLocalValidator(t *testing.T) {
	f := filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(f, []byte("nameserver 10.0.0.2\nnameserver 127.0.0.53\n"), 0o644)
	if got := LocalValidator(f); got != "127.0.0.53:53" {
		t.Fatalf("got %q", got)
	}
	os.WriteFile(f, []byte("nameserver 8.8.8.8\n"), 0o644)
	if got := LocalValidator(f); got != "" {
		t.Fatalf("a remote resolver was chosen: %q", got)
	}
	// Only the first local one: a second, which may be a stub that does not
	// validate, is used only when the owner names it.
	os.WriteFile(f, []byte("nameserver 127.0.0.1\nnameserver 9.9.9.9\nnameserver ::1\n"), 0o644)
	if got := LocalValidator(f); got != "127.0.0.1:53" {
		t.Fatalf("local list: %q", got)
	}
}

// world is a fake DNS and HTTPS for the Resolver.
type world struct {
	txt      map[string][]string
	policy   map[string][]byte
	srv      map[string][]*net.SRV
	fetches  int
	fetchErr error
}

func (w *world) resolver(now *time.Time) *Resolver {
	return &Resolver{
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			if v, ok := w.txt[name]; ok {
				return v, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		},
		Fetch: func(_ context.Context, d string) ([]byte, error) {
			w.fetches++
			if w.fetchErr != nil {
				return nil, w.fetchErr
			}
			if b, ok := w.policy[d]; ok {
				return b, nil
			}
			return nil, errors.New("404")
		},
		Now: func() time.Time { return *now },
	}
}

func publish(w *world, domain string, p *Policy) {
	b := p.Marshal()
	w.txt[SignalName(domain)] = []string{"v=spf1 -all", Signal(b)}
	w.policy[domain] = b
}

func TestResolver(t *testing.T) {
	now := t0
	lk := lineKey(t)
	sk := sealKey(t, t0)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "a.example", NewPolicy("a.example", lk, []*SealPublic{sk.Public}, 3*time.Hour))
	r := w.resolver(&now)
	ctx := context.Background()

	tr, err := r.Lookup(ctx, "A.example.")
	if err != nil || tr.Source != SourcePolicy || tr.Seal == nil || tr.Seal.ID() != sk.Public.ID() || tr.LineKey == nil {
		t.Fatalf("policy lookup: %+v %v", tr, err)
	}
	if _, err := r.Lookup(ctx, "c.example"); !errors.Is(err, ErrNotPublished) {
		t.Fatalf("unpublished domain: %v", err)
	}

	// Cached: DNS and the policy are not asked again inside the hour.
	r.Lookup(ctx, "a.example")
	if w.fetches != 1 {
		t.Fatalf("fetched %d times", w.fetches)
	}
	// After the hour the same TXT id reuses the policy without a fetch.
	now = t0.Add(61 * time.Minute)
	r.Lookup(ctx, "a.example")
	if w.fetches != 1 {
		t.Fatalf("same id fetched again: %d", w.fetches)
	}
	// A new id whose fetch is blocked keeps the old policy until its
	// max_age (3 hours) ends, then gives up.
	w.txt[SignalName("a.example")] = []string{"v=AZ1; id=changed"}
	w.fetchErr = errors.New("blocked")
	now = t0.Add(2*time.Hour + 30*time.Minute)
	if tr, err := r.Lookup(ctx, "a.example"); err != nil || tr.Seal == nil {
		t.Fatalf("cached policy not kept on a failed fetch: %+v %v", tr, err)
	}
	if w.fetches != 2 {
		t.Fatalf("new id not fetched: %d", w.fetches)
	}
	now = t0.Add(4 * time.Hour)
	r.Forget("a.example")
	// The TXT record is still there but no policy can be had: the keys
	// are unknown, which the Sealer treats as before (plain) and the Opener
	// as a reason to wait.
	if _, err := r.Lookup(ctx, "a.example"); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("stale policy still used: %v", err)
	}
	w.fetchErr = nil
	publish(w, "a.example", NewPolicy("a.example", lk, []*SealPublic{sk.Public}, 3*time.Hour))

	// A pin set by hand wins, and the policy's keys are dropped when its
	// Line key is not that pin.
	r = w.resolver(&now)
	r.Pinned = map[string]string{"a.example": PinOfKey(lineKey(t).Public().(ed25519.PublicKey))}
	tr, err = r.Lookup(ctx, "a.example")
	if err != nil || tr.Source != SourcePinned || tr.Seal != nil || tr.LineKey != nil || tr.Note == "" {
		t.Fatalf("pinned mismatch: %+v %v", tr, err)
	}
	r.Pinned = map[string]string{"a.example": PinOfKey(lk.Public().(ed25519.PublicKey))}
	r.Forget("a.example")
	if tr, err := r.Lookup(ctx, "a.example"); err != nil || tr.Seal == nil {
		t.Fatalf("pinned match: %+v %v", tr, err)
	}
}

func TestResolverDANE(t *testing.T) {
	now := t0
	lk := lineKey(t)
	sk := sealKey(t, t0)
	pin := PinOfKey(lk.Public().(ed25519.PublicKey))
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{
		"a.example": {{Target: "line.a.example.", Port: 7443}},
	}}
	ctx := context.Background()

	// DANE alone gives a pin and no sealing key.
	r := w.resolver(&now)
	r.DANE = &DNSSEC{Server: fakeDNS(t, true, dnsmessage.RCodeSuccess, tlsaData(t, pin))}
	tr, err := r.Lookup(ctx, "a.example")
	if err != nil || tr.Source != SourceDANE || tr.Pin != pin || tr.Seal != nil {
		t.Fatalf("DANE only: %+v %v", tr, err)
	}
	// DANE plus a matching policy gives both.
	publish(w, "a.example", NewPolicy("a.example", lk, []*SealPublic{sk.Public}, time.Hour))
	r.Forget("a.example")
	tr, err = r.Lookup(ctx, "a.example")
	if err != nil || tr.Source != SourceDANE || tr.Seal == nil {
		t.Fatalf("DANE + policy: %+v %v", tr, err)
	}
	// A policy whose Line key differs from DANE: two checked sources
	// disagree, so mail to the domain waits.
	publish(w, "a.example", NewPolicy("a.example", lineKey(t), []*SealPublic{sk.Public}, time.Hour))
	r.Forget("a.example")
	if tr, err := r.Lookup(ctx, "a.example"); !errors.Is(err, ErrTrustConflict) {
		t.Fatalf("DANE vs policy: %+v %v", tr, err)
	}
	// An unsigned zone falls back to the policy.
	r = w.resolver(&now)
	r.DANE = &DNSSEC{Server: fakeDNS(t, false, dnsmessage.RCodeSuccess, tlsaData(t, pin))}
	tr, err = r.Lookup(ctx, "a.example")
	if err != nil || tr.Source != SourcePolicy {
		t.Fatalf("unsigned zone: %+v %v", tr, err)
	}
}

type capture struct {
	from, rcpt string
	raw        []byte
}

func (c *capture) Send(_ context.Context, from, rcpt string, raw []byte) error {
	c.from, c.rcpt, c.raw = from, rcpt, raw
	return nil
}

func (c *capture) Handle(_ context.Context, from, rcpt string, raw []byte) (relay.Result, error) {
	c.from, c.rcpt, c.raw = from, rcpt, raw
	return relay.Forwarded, nil
}

func TestSealerOpener(t *testing.T) {
	now := t0
	aLine, bLine := lineKey(t), lineKey(t)
	bSeal := sealKey(t, t0)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "a.example", NewPolicy("a.example", aLine, nil, time.Hour))
	publish(w, "b.example", NewPolicy("b.example", bLine, []*SealPublic{bSeal.Public}, time.Hour))
	ctx := context.Background()

	out := &capture{}
	s := &Sealer{Next: out, Resolver: w.resolver(&now), Signer: aLine, Now: func() time.Time { return now }, Stats: &Stats{}}
	if err := s.Send(ctx, "sam@a.example", "you@b.example", []byte(innerMsg)); err != nil {
		t.Fatal(err)
	}
	if !IsSealed(out.raw) {
		t.Fatal("mail to a domain with a sealing key went out plain")
	}
	if err := s.Send(ctx, "sam@a.example", "x@c.example", []byte(innerMsg)); err != nil || IsSealed(out.raw) {
		t.Fatal("mail to a domain without a key was sealed")
	}
	s.Send(ctx, "sam@a.example", "you@b.example", []byte(innerMsg))
	sealed := out.raw
	if s.Stats.Snapshot()["sealed"] != 2 {
		t.Fatalf("stats %v", s.Stats.Snapshot())
	}

	keys := Keys{Dir: t.TempDir()}
	if err := keys.Add(bSeal); err != nil {
		t.Fatal(err)
	}
	got := &capture{}
	o := &Opener{Next: got, Keys: keys, Resolver: w.resolver(&now), Domain: "b.example", Now: func() time.Time { return now }}

	// Signed by a's published key.
	if _, err := o.Handle(ctx, "bounce@relay.example", "you@b.example", sealed); err != nil {
		t.Fatal(err)
	}
	if got.from != "sam@a.example" || !bytes.HasSuffix(got.raw, []byte(innerMsg)) ||
		!bytes.HasPrefix(got.raw, []byte("Authentication-Results: b.example; none (AliasZero sealed mail, signed Ed25519 and ML-DSA-65 by the policy key of a.example)\r\n")) {
		t.Fatalf("signed open: from %q\n%s", got.from, got.raw)
	}

	// Plain mail passes through untouched.
	o.Handle(ctx, "x@c.example", "you@b.example", []byte(innerMsg))
	if string(got.raw) != innerMsg {
		t.Fatal("plain mail was changed")
	}

	// Signed with a key a.example did not publish: not taken. The key is
	// looked up once more first, and since a.example may be in the middle
	// of a key change, the answer is temporary, never a bounce, and it
	// gives no detail.
	s.Signer = lineKey(t)
	s.Send(ctx, "sam@a.example", "you@b.example", []byte(innerMsg))
	before := got.raw
	_, err := o.Handle(ctx, "bounce@relay.example", "you@b.example", out.raw)
	var rj relay.Rejected
	if err == nil || errors.As(err, &rj) || !bytes.Equal(got.raw, before) || strings.Contains(err.Error(), "a.example") {
		t.Fatalf("forged signature: %v", err)
	}

	// Unsigned from a domain that publishes a Line key: its signatures were
	// dropped, so it is refused even with a DMARC pass from the edge.
	s.Signer = nil
	s.Send(ctx, "sam@a.example", "you@b.example", []byte(innerMsg))
	withAR := append([]byte("Authentication-Results: mx.cloudflare.net;\r\n dmarc=pass header.from=a.example\r\n"), out.raw...)
	if _, err := o.Handle(ctx, "bounce@relay.example", "you@b.example", withAR); !errors.As(err, &rj) {
		t.Fatalf("unsigned sealed mail from a signing domain: %v", err)
	}

	// Unsigned from a domain that publishes nothing: the edge's DMARC
	// result is copied inside.
	plainMsg := strings.ReplaceAll(innerMsg, "a.example", "u.example")
	s.Send(ctx, "sam@u.example", "you@b.example", []byte(plainMsg))
	withAR = append([]byte("Authentication-Results: mx.cloudflare.net;\r\n dmarc=pass header.from=u.example\r\n"), out.raw...)
	if _, err := o.Handle(ctx, "bounce@relay.example", "you@b.example", withAR); err != nil {
		t.Fatal(err)
	}
	if got.from != "bounce@relay.example" || !bytes.HasPrefix(got.raw, []byte("Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=u.example\r\n")) {
		t.Fatalf("unsigned open: from %q\n%s", got.from, got.raw)
	}
	if _, err := o.Handle(ctx, "bounce@relay.example", "you@b.example", out.raw); err == nil {
		t.Fatal("unsigned sealed mail with no receiving-server result was accepted")
	}
	for name, ar := range map[string]string{
		"another authserv-id":     "Authentication-Results: not-the-edge.example; dmarc=pass header.from=u.example\r\n",
		"DMARC fail":              "Authentication-Results: mx.cloudflare.net; dmarc=fail header.from=u.example\r\n",
		"pass for another domain": "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=a.example\r\n",
		"edge id claimed twice": "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=u.example\r\n" +
			"Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=u.example\r\n",
	} {
		if _, err := o.Handle(ctx, "bounce@relay.example", "you@b.example", append([]byte(ar), out.raw...)); err == nil {
			t.Fatalf("unsigned sealed mail accepted with %s", name)
		}
	}

	// The outer From must be the From inside.
	spoof := []byte(strings.Replace(innerMsg, "sam@a.example", "boss@d.example", 1))
	s.Send(ctx, "sam@a.example", "you@b.example", spoof)
	moved := bytes.Replace(out.raw, []byte("From: boss@d.example"), []byte("From: sam@a.example"), 1)
	if _, err := o.Handle(ctx, "x", "you@b.example", append([]byte("Authentication-Results: mx.cloudflare.net; dmarc=pass\r\n"), moved...)); err == nil {
		t.Fatal("outer From that differs from the inner From was accepted")
	}

	// Too old.
	s.Signer = aLine
	s.Send(ctx, "sam@a.example", "you@b.example", []byte(innerMsg))
	now = t0.Add(MaxAge + time.Hour)
	if _, err := o.Handle(ctx, "x", "you@b.example", out.raw); err == nil {
		t.Fatal("a week-old sealed message was accepted")
	}
}

type fakeLooker struct{ t Trust }

func (f fakeLooker) Lookup(context.Context, string) (Trust, error) { return f.t, nil }

func TestGuard(t *testing.T) {
	now := t0
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	bSeal := sealKey(t, t0)
	publish(w, "a.example", NewPolicy("a.example", lineKey(t), nil, time.Hour))
	publish(w, "b.example", NewPolicy("b.example", lineKey(t), []*SealPublic{bSeal.Public}, time.Hour))
	ctx := context.Background()

	asked := map[string]bool{}
	mtaSTSOnly := func(_ context.Context, d string) (string, error) {
		asked[d] = true
		return "", errors.New("no MTA-STS enforce, no DANE")
	}
	g := Guard(w.resolver(&now), mtaSTSOnly)

	how, err := g(ctx, "b.example")
	if err != nil || !strings.Contains(how, "sealed envelope") {
		t.Fatalf("fallback to a domain with a sealing key: %q %v", how, err)
	}
	if asked["b.example"] {
		t.Fatal("MX check asked for a domain whose fallback is sealed")
	}
	// A policy without a sealing key, or no policy at all, leaves the
	// decision to the MX check.
	for _, d := range []string{"a.example", "c.example"} {
		if _, err := g(ctx, d); err == nil || !asked[d] {
			t.Fatalf("%s: fallback let through without the MX check", d)
		}
	}
	if _, err := Guard(w.resolver(&now), nil)(ctx, "c.example"); err != nil {
		t.Fatal("a nil next must let the fallback through")
	}
}

func TestSealerNeverSendsPlainWhenSealingFails(t *testing.T) {
	out := &capture{}
	bad := &SealPublic{KEM: 0xffff, Expires: t0.Add(time.Hour)}
	s := &Sealer{Next: out, Resolver: fakeLooker{Trust{Domain: "b.example", Seal: bad}}, Signer: lineKey(t), Now: func() time.Time { return t0 }, Stats: &Stats{}}
	err := s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	if !errors.Is(err, ErrSealFailed) {
		t.Fatalf("err %v, want ErrSealFailed", err)
	}
	if out.raw != nil {
		t.Fatal("mail went out plain after sealing failed")
	}
}
