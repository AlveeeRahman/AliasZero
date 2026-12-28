package pipe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"golang.org/x/net/dns/dnsmessage"
)

// sealedTo reports whether a message to you@b.example went out sealed.
func sendOnce(t *testing.T, s *Sealer, out *capture) (bool, error) {
	t.Helper()
	out.raw = nil
	err := s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	return out.raw != nil && IsSealed(out.raw), err
}

// RFC 8461 sections 3.1 and 3.3: a cached policy that has not run out is
// still applied when DNS fails or the TXT record seems to be gone.
func TestCachedPolicySurvivesDNSTrouble(t *testing.T) {
	now := t0
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	bSeal := sealKey(t, t0)
	publish(w, "b.example", NewPolicy("b.example", lineKey(t), []*SealPublic{bSeal.Public}, 24*time.Hour))
	r := w.resolver(&now)
	out := &capture{}
	s := &Sealer{Next: out, Resolver: r, Signer: lineKey(t), Now: func() time.Time { return now }, Stats: &Stats{}}
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("first send: sealed %v, %v", sealed, err)
	}
	good := r.LookupTXT
	r.LookupTXT = func(_ context.Context, n string) ([]string, error) {
		return nil, &net.DNSError{Err: "i/o timeout", Name: n, IsTimeout: true}
	}
	now = t0.Add(61 * time.Minute)
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("DNS timeout with a cached policy: sealed %v, %v", sealed, err)
	}
	r.LookupTXT = good
	delete(w.txt, SignalName("b.example"))
	now = t0.Add(3 * time.Hour)
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("TXT gone with a cached policy: sealed %v, %v", sealed, err)
	}
	if w.fetches != 1 {
		t.Fatalf("policy fetched %d times, want once", w.fetches)
	}
	// Once the cached policy has run out, a missing record means what it
	// says.
	now = t0.Add(25 * time.Hour)
	if sealed, err := sendOnce(t, s, out); sealed || err != nil {
		t.Fatalf("TXT gone after max_age: sealed %v, %v", sealed, err)
	}
	// A domain never seen before, with DNS failing, goes as it always did.
	r.LookupTXT = func(_ context.Context, n string) ([]string, error) {
		return nil, &net.DNSError{Err: "i/o timeout", Name: n, IsTimeout: true}
	}
	out.raw = nil
	if err := s.Send(context.Background(), "sam@a.example", "x@c.example", []byte(innerMsg)); err != nil || IsSealed(out.raw) {
		t.Fatalf("unknown domain with DNS failing: %v", err)
	}
}

// splitDNS answers SRV and TLSA queries with their own AD bit.
func splitDNS(t *testing.T, srvAD, tlsaAD bool, srvTarget string, tlsa []byte) string {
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
			ad := tlsaAD
			if q.Type == dnsmessage.TypeSRV {
				ad = srvAD
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, AuthenticData: ad, RecursionAvailable: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if q.Type == dnsmessage.TypeSRV {
				tn, _ := dnsmessage.NewName(srvTarget)
				b.SRVResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET, TTL: 300},
					dnsmessage.SRVResource{Priority: 10, Port: 7443, Target: tn})
			} else {
				b.UnknownResource(dnsmessage.ResourceHeader{Name: q.Name, Type: typeTLSA, Class: dnsmessage.ClassINET, TTL: 300},
					dnsmessage.UnknownResource{Type: typeTLSA, Data: tlsa})
			}
			out, err := b.Finish()
			if err == nil {
				pc.WriteTo(out, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// RFC 7672 sections 2.2.1 and 2.2.2: DANE counts only when the SRV record
// that names the listener is itself validated.
func TestDANENeedsASecureSRV(t *testing.T) {
	now := t0
	real, attacker := lineKey(t), lineKey(t)
	bSeal := sealKey(t, t0)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "b.example", NewPolicy("b.example", real, []*SealPublic{bSeal.Public}, 24*time.Hour))
	attackerPin := tlsaData(t, PinOfKey(attacker.Public().(ed25519.PublicKey)))

	// A forged, unvalidated SRV answer pointing into a signed zone of the
	// forger's own is ignored, and the policy decides.
	r := w.resolver(&now)
	r.DANE = &DNSSEC{Server: splitDNS(t, false, true, "line.attacker.example.", attackerPin)}
	tr, err := r.Lookup(context.Background(), "b.example")
	if err != nil || tr.Source != SourcePolicy || tr.Seal == nil || tr.Seal.ID() != bSeal.Public.ID() {
		t.Fatalf("insecure SRV: %+v %v", tr, err)
	}
	out := &capture{}
	s := &Sealer{Next: out, Resolver: r, Signer: lineKey(t), Now: func() time.Time { return now }}
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("insecure SRV: sealed %v, %v", sealed, err)
	}

	// A validated SRV and TLSA that name another key than the policy: the
	// two checked sources disagree, so the mail waits, never plain.
	r = w.resolver(&now)
	r.DANE = &DNSSEC{Server: splitDNS(t, true, true, "line.b.example.", attackerPin)}
	s.Resolver = r
	sealed, err := sendOnce(t, s, out)
	if sealed || out.raw != nil || !errors.Is(err, ErrSealFailed) {
		t.Fatalf("secure disagreement: sealed %v, sent %v, %v", sealed, out.raw != nil, err)
	}
}

func openerPair(t *testing.T, now *time.Time) (*Sealer, *capture, *Opener, *capture) {
	t.Helper()
	aLine, bLine := lineKey(t), lineKey(t)
	bSeal := sealKey(t, t0)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "a.example", NewPolicy("a.example", aLine, nil, 24*time.Hour))
	publish(w, "b.example", NewPolicy("b.example", bLine, []*SealPublic{bSeal.Public}, 24*time.Hour))
	out := &capture{}
	s := &Sealer{Next: out, Resolver: w.resolver(now), Signer: aLine, Now: func() time.Time { return *now }}
	keys := Keys{Dir: t.TempDir()}
	if err := keys.Add(bSeal); err != nil {
		t.Fatal(err)
	}
	got := &capture{}
	o := &Opener{Next: got, Keys: keys, Resolver: w.resolver(now), Domain: "b.example", Now: func() time.Time { return *now }}
	return s, out, o, got
}

type failOnce struct {
	capture
	fail bool
}

func (f *failOnce) Handle(ctx context.Context, from, rcpt string, raw []byte) (relay.Result, error) {
	if f.fail {
		f.fail = false
		return "", errors.New("busy")
	}
	return f.capture.Handle(ctx, from, rcpt, raw)
}

// RFC 9180 section 9.7.3: HPKE has no replay protection of its own.
func TestReplayedEnvelopeIsDropped(t *testing.T) {
	now := t0
	s, out, o, _ := openerPair(t, &now)
	ff := &failOnce{fail: true}
	o.Next = ff
	if err := s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg)); err != nil {
		t.Fatal(err)
	}
	sealed := out.raw
	// A temporary failure downstream: the same bytes, sent again, go in.
	if _, err := o.Handle(context.Background(), "x", "you@b.example", sealed); err == nil {
		t.Fatal("downstream failure not passed back")
	}
	if res, err := o.Handle(context.Background(), "x", "you@b.example", sealed); err != nil || res == relay.Dropped {
		t.Fatalf("retry after a temporary failure: %v %v", res, err)
	}
	ff.raw = nil
	now = now.Add(3 * 24 * time.Hour)
	res, err := o.Handle(context.Background(), "x", "you@b.example", sealed)
	if err != nil || res != relay.Dropped || ff.raw != nil {
		t.Fatalf("replay three days later: %v %v, handed on %v", res, err, ff.raw != nil)
	}
	// A new seal of the same message is a new envelope.
	s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	if res, err := o.Handle(context.Background(), "x", "you@b.example", out.raw); err != nil || res == relay.Dropped {
		t.Fatalf("new seal: %v %v", res, err)
	}
}

// The sender's domain can't be looked up just now: the mail waits instead
// of being judged without its keys.
func TestSenderLookupErrorIsTemporary(t *testing.T) {
	now := t0
	s, out, o, _ := openerPair(t, &now)
	s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	r := o.Resolver.(*Resolver)
	r.LookupTXT = func(_ context.Context, n string) ([]string, error) {
		return nil, &net.DNSError{Err: "i/o timeout", Name: n, IsTimeout: true}
	}
	_, err := o.Handle(context.Background(), "x", "you@b.example", out.raw)
	var rj relay.Rejected
	if err == nil || errors.As(err, &rj) {
		t.Fatalf("lookup error: want a temporary error, got %v", err)
	}
}

// draft-connolly-cfrg-ml-dsa-security-considerations section 3.2.1: hedged
// signing for each message.
func TestSealedMailSignaturesAreHedged(t *testing.T) {
	now := t0
	s, out, o, got := openerPair(t, &now)
	var sigs [][]byte
	for range 2 {
		s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
		keys, _ := o.Keys.Load()
		in, err := Open(keys, "you@b.example", out.raw)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, in.pqsig)
		if _, err := o.Handle(context.Background(), "x", "you@b.example", out.raw); err != nil {
			t.Fatalf("hedged signature not accepted: %v", err)
		}
		if !bytes.Contains(got.raw, []byte("Ed25519 and ML-DSA-65")) {
			t.Fatal("ML-DSA signature not checked")
		}
	}
	// Same message, same second: only fresh randomness makes them differ.
	if bytes.Equal(sigs[0], sigs[1]) {
		t.Fatal("ML-DSA signatures of the same message are the same: deterministic signing")
	}
}

// RFC 9180 section 9.7.6: HPKE does not hide the length.
func TestPaddingHidesCloseSizes(t *testing.T) {
	now := t0
	s, out, o, got := openerPair(t, &now)
	size := func(body int) int {
		msg := innerMsg + string(bytes.Repeat([]byte("x"), body))
		if err := s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(msg)); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Handle(context.Background(), "x", "you@b.example", out.raw); err != nil {
			t.Fatal(err)
		}
		if !bytes.HasSuffix(got.raw, []byte(msg)) {
			t.Fatal("padding changed the message")
		}
		return len(out.raw)
	}
	// 41 messages from 9,000 to 9,800 bytes come out in at most three
	// sizes: close sizes can't be told apart.
	sizes := map[int]bool{}
	for body := 9000; body <= 9800; body += 20 {
		sizes[size(body)] = true
	}
	if len(sizes) > 3 {
		t.Fatalf("41 close message sizes sealed to %d different sizes", len(sizes))
	}
	for _, l := range []int{1, 2, 100, 5000, 70000, 1 << 20, 25 << 20} {
		p := padme(l)
		if p < l || p > l+l/8+1 {
			t.Fatalf("padme(%d) = %d", l, p)
		}
	}
}

// A reader from before 2.2.3 skips header keys it doesn't know, so padded
// mail opens there to exactly the same message.
func TestPaddedInnerReadsLikeBefore(t *testing.T) {
	pt := []byte("from: a@x.example\nrcpt: b@y.example\nsent: 1800000000\npad: 0000000000\n\nhello\r\n")
	in, err := parseInner(pt)
	if err != nil || string(in.Raw) != "hello\r\n" || in.From != "a@x.example" {
		t.Fatalf("%+v %v", in, err)
	}
}

func TestSealKeyLife(t *testing.T) {
	// A key and its time after expiry bound what a stolen key opens.
	if SealKeyLife+KeepAfterExpiry > 45*24*time.Hour {
		t.Fatalf("a sealing key can open mail for %v", SealKeyLife+KeepAfterExpiry)
	}
	// Mail sealed just before expiry must still open after a long queue.
	if KeepAfterExpiry <= MaxAge {
		t.Fatalf("KeepAfterExpiry %v does not cover MaxAge %v", KeepAfterExpiry, MaxAge)
	}
}
