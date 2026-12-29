package pipe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/line"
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

// A hand-pinned Line peer that publishes no policy: the checked Line
// connection is the proof, so its sealed mail is not refused for lacking
// a Cloudflare result.
func TestSealedMailFromAPinnedLinePeer(t *testing.T) {
	now := t0
	bSeal := sealKey(t, t0)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "b.example", NewPolicy("b.example", lineKey(t), []*SealPublic{bSeal.Public}, 24*time.Hour))
	out := &capture{}
	s := &Sealer{Next: out, Resolver: w.resolver(&now), Signer: lineKey(t), Now: func() time.Time { return now }}
	if err := s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg)); err != nil {
		t.Fatal(err)
	}
	keys := Keys{Dir: t.TempDir()}
	keys.Add(bSeal)
	r := w.resolver(&now)
	r.Pinned = map[string]string{"a.example": "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
	o := &Opener{Next: &capture{}, Keys: keys, Resolver: r, Domain: "b.example", Now: func() time.Time { return now }}
	raw := append([]byte("Authentication-Results: b.example; none (AliasZero Line, pinned key of peer a.example)\r\n"), out.raw...)
	if _, err := o.Handle(line.WithPeer(context.Background(), "a.example"), "sam@a.example", "you@b.example", raw); err != nil {
		t.Fatalf("pinned peer over Line: %v", err)
	}
	// The same bytes not over Line (no peer in the context) need the edge.
	if _, err := o.Handle(context.Background(), "sam@a.example", "you@b.example", raw); err == nil {
		t.Fatal("accepted without Line and without the edge's DMARC pass")
	}
	// Over Line from another peer: no.
	s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	if _, err := o.Handle(line.WithPeer(context.Background(), "evil.example"), "x", "you@b.example", out.raw); err == nil {
		t.Fatal("accepted from another Line peer")
	}
}

// A domain that signals a policy which can't be fetched is not treated as
// a domain without keys: its unsigned sealed mail waits.
func TestBlockedPolicyFetchDoesNotDropTheSigningRule(t *testing.T) {
	now := t0
	s, out, o, _ := openerPair(t, &now)
	s.Signer = nil
	s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	raw := append([]byte("Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=a.example\r\n"), out.raw...)
	r := o.Resolver.(*Resolver)
	r.Fetch = func(context.Context, string) ([]byte, error) { return nil, errors.New("connection reset") }
	_, err := o.Handle(context.Background(), "x", "you@b.example", raw)
	var rj relay.Rejected
	if err == nil || errors.As(err, &rj) {
		t.Fatalf("policy fetch blocked: want a temporary error, got %v", err)
	}
}

// RFC 7672 sections 2.1.1 and 2.2: a bad answer from a signed zone delays
// delivery instead of turning DANE off.
func TestDANEErrorHoldsMailToAPolicyDomain(t *testing.T) {
	now := t0
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "b.example", NewPolicy("b.example", lineKey(t), []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour))
	r := w.resolver(&now)
	r.DANE = &DNSSEC{Server: fakeDNS(t, true, dnsmessage.RCodeServerFailure)}
	out := &capture{}
	s := &Sealer{Next: out, Resolver: r, Signer: lineKey(t), Now: func() time.Time { return now }}
	if sealed, err := sendOnce(t, s, out); sealed || out.raw != nil || !errors.Is(err, ErrSealFailed) {
		t.Fatalf("SERVFAIL for a policy domain: sealed %v, %v", sealed, err)
	}
	// A domain without a policy is not held by a DNS failure.
	out.raw = nil
	if err := s.Send(context.Background(), "sam@a.example", "x@c.example", []byte(innerMsg)); err != nil || out.raw == nil {
		t.Fatalf("SERVFAIL for a domain without a policy: %v", err)
	}
}

// After a conflict the policy stays cached, so a later DNS failure does
// not leave the domain without one.
func TestConflictKeepsThePolicyCached(t *testing.T) {
	now := t0
	attacker := lineKey(t)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "b.example", NewPolicy("b.example", lineKey(t), []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour))
	r := w.resolver(&now)
	r.DANE = &DNSSEC{Server: splitDNS(t, true, true, "line.b.example.", tlsaData(t, PinOfKey(attacker.Public().(ed25519.PublicKey))))}
	if _, err := r.Lookup(context.Background(), "b.example"); !errors.Is(err, ErrTrustConflict) {
		t.Fatal(err)
	}
	// DANE settles, then DNS fails for the TXT record.
	r.DANE = nil
	r.LookupTXT = func(_ context.Context, n string) ([]string, error) {
		return nil, &net.DNSError{Err: "i/o timeout", Name: n, IsTimeout: true}
	}
	now = t0.Add(15 * time.Minute)
	if tr, err := r.Lookup(context.Background(), "b.example"); err != nil || tr.Seal == nil {
		t.Fatalf("after a conflict and a DNS failure: %+v %v", tr, err)
	}
}

// A signed message sealed again under a new envelope is still a copy.
func TestResealedSignedCopyIsDropped(t *testing.T) {
	now := t0
	s, out, o, _ := openerPair(t, &now)
	s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	if res, err := o.Handle(context.Background(), "x", "you@b.example", out.raw); err != nil || res == relay.Dropped {
		t.Fatalf("first: %v %v", res, err)
	}
	keys, _ := o.Keys.Load()
	in, err := Open(keys, "you@b.example", out.raw)
	if err != nil {
		t.Fatal(err)
	}
	// Someone holding the plaintext puts the signed message in a new
	// envelope with the same inner header.
	again := resealInner(t, keys[0].Public, in)
	if res, err := o.Handle(context.Background(), "x", "you@b.example", again); err != nil || res != relay.Dropped {
		t.Fatalf("resealed copy: %v %v", res, err)
	}
}

func TestPaddingPastTheCapRounds(t *testing.T) {
	for _, n := range []int{17_000_000, 17_000_001, 17_000_002} {
		var b bytes.Buffer
		writePad(&b, n)
		if total := n + b.Len(); total%maxPad != 0 && total != maxSealedPlain {
			t.Fatalf("n=%d padded to %d, not a whole number of %d", n, total, maxPad)
		}
	}
	var b bytes.Buffer
	writePad(&b, maxSealedPlain+10)
	if b.Len() != len("pad: \n") {
		t.Fatalf("a mail already at the limit got %d bytes of padding", b.Len()-len("pad: \n"))
	}
}

// resealInner seals in's signed inner header and message again, under a
// fresh HPKE envelope.
func resealInner(t *testing.T, to *SealPublic, in *Inner) []byte {
	t.Helper()
	var pt bytes.Buffer
	pt.WriteString("from: " + in.From + "\nrcpt: " + in.Rcpt + "\nsent: " + strconv.FormatInt(in.Sent.Unix(), 10) + "\n")
	pt.WriteString("sig: " + b64(in.sig) + "\npqsig: " + b64(in.pqsig) + "\n\n")
	pt.Write(in.Raw)
	enc, sender, err := hpke.NewSender(to.pub, kdf(), aead(), info(domainOf(in.Rcpt)))
	if err != nil {
		t.Fatal(err)
	}
	var h bytes.Buffer
	h.Write(envMagic)
	h.Write(keyID(to.KEM, to.Raw))
	binary.Write(&h, binary.BigEndian, to.KEM)
	binary.Write(&h, binary.BigEndian, uint16(len(enc)))
	h.Write(enc)
	ct, err := sender.Seal(h.Bytes(), pt.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := outerMessage(headerFrom(in.Raw, in.From), in.Rcpt, append(h.Bytes(), ct...), t0)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The UTF-8 spelling of a domain that publishes a Line key is held to the
// same rule as its punycode spelling.
func TestIDNSenderMustSignToo(t *testing.T) {
	now := t0
	idnLine, bLine := lineKey(t), lineKey(t)
	bSeal := sealKey(t, t0)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "xn--bcher-kva.example", NewPolicy("xn--bcher-kva.example", idnLine, nil, 24*time.Hour))
	publish(w, "b.example", NewPolicy("b.example", bLine, []*SealPublic{bSeal.Public}, 24*time.Hour))
	out := &capture{}
	s := &Sealer{Next: out, Resolver: w.resolver(&now), Now: func() time.Time { return now }}
	msg := "From: Shop <info@bücher.example>\r\nTo: you@b.example\r\nSubject: hi\r\n\r\nx\r\n"
	if err := s.Send(context.Background(), "info@bücher.example", "you@b.example", []byte(msg)); err != nil {
		t.Fatal(err)
	}
	keys := Keys{Dir: t.TempDir()}
	keys.Add(bSeal)
	o := &Opener{Next: &capture{}, Keys: keys, Resolver: w.resolver(&now), Domain: "b.example", Now: func() time.Time { return now }}
	raw := append([]byte("Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=xn--bcher-kva.example\r\n"), out.raw...)
	if _, err := o.Handle(context.Background(), "x", "you@b.example", raw); err == nil {
		t.Fatal("unsigned sealed mail from the UTF-8 spelling of a signing domain was accepted")
	}
}

// A pin set by hand wins over DANE, so a DANE error does not hold mail to
// a pinned peer.
func TestPinnedPeerNotHeldByDANEError(t *testing.T) {
	now := t0
	lk := lineKey(t)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "b.example", NewPolicy("b.example", lk, []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour))
	r := w.resolver(&now)
	r.Pinned = map[string]string{"b.example": PinOfKey(lk.Public().(ed25519.PublicKey))}
	r.DANE = &DNSSEC{Server: fakeDNS(t, true, dnsmessage.RCodeServerFailure)}
	if tr, err := r.Lookup(context.Background(), "b.example"); err != nil || tr.Seal == nil {
		t.Fatalf("pinned peer with a DANE error: %+v %v", tr, err)
	}
}

// A pin with a policy that can't be fetched is looked at again after five
// minutes, not an hour.
func TestMissingPolicyIsTriedAgainSoon(t *testing.T) {
	now := t0
	lk := lineKey(t)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "b.example", NewPolicy("b.example", lk, []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour))
	w.fetchErr = errors.New("reset")
	r := w.resolver(&now)
	r.Pinned = map[string]string{"b.example": PinOfKey(lk.Public().(ed25519.PublicKey))}
	if tr, err := r.Lookup(context.Background(), "b.example"); err != nil || !tr.PolicyMissing {
		t.Fatalf("%+v %v", tr, err)
	}
	w.fetchErr = nil
	now = t0.Add(6 * time.Minute)
	if tr, err := r.Lookup(context.Background(), "b.example"); err != nil || tr.Seal == nil {
		t.Fatalf("six minutes later: %+v %v", tr, err)
	}
}

// After a conflict the policy is fetched again, so a domain that changed
// its keys with DANE first is not stuck until the old policy runs out.
func TestConflictFetchesThePolicyAgain(t *testing.T) {
	now := t0
	oldKey, newKey := lineKey(t), lineKey(t)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	pol := NewPolicy("b.example", oldKey, []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour)
	publish(w, "b.example", pol)
	r := w.resolver(&now)
	r.DANE = &DNSSEC{Server: splitDNS(t, true, true, "line.b.example.", tlsaData(t, PinOfKey(newKey.Public().(ed25519.PublicKey))))}
	if _, err := r.Lookup(context.Background(), "b.example"); !errors.Is(err, ErrTrustConflict) {
		t.Fatal(err)
	}
	// The new policy is served under the same TXT id (only the file
	// changed so far).
	w.policy["b.example"] = NewPolicy("b.example", newKey, []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour).Marshal()
	now = t0.Add(11 * time.Minute)
	if tr, err := r.Lookup(context.Background(), "b.example"); err != nil || tr.Seal == nil || tr.Source != SourceDANE {
		t.Fatalf("after the domain finished its change: %+v %v", tr, err)
	}
}

// A policy fetched before a restart still counts after it, so blocking DNS
// when the service starts again does not switch sealing off.
func TestKeptPolicySurvivesRestart(t *testing.T) {
	now := t0
	dir := t.TempDir()
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "b.example", NewPolicy("b.example", lineKey(t), []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour))
	r := w.resolver(&now)
	r.Keep = dir
	// A lookup for incoming mail reads what is kept but adds nothing.
	if _, err := r.Lookup(context.Background(), "b.example"); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("a lookup for incoming mail kept %d files", len(ents))
	}
	r.Forget("b.example")
	out := &capture{}
	s := &Sealer{Next: out, Resolver: r, Signer: lineKey(t), Now: func() time.Time { return now }, Stats: &Stats{}}
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("first send: sealed %v, %v", sealed, err)
	}
	fetches := w.fetches
	timeout := func(_ context.Context, n string) ([]string, error) {
		return nil, &net.DNSError{Err: "i/o timeout", Name: n, IsTimeout: true}
	}
	// The restart: a new resolver with an empty memory and DNS down.
	restart := func() *Sealer {
		r2 := w.resolver(&now)
		r2.Keep = dir
		r2.LookupTXT = timeout
		return &Sealer{Next: out, Resolver: r2, Signer: lineKey(t), Now: func() time.Time { return now }, Stats: &Stats{}}
	}
	now = t0.Add(2 * time.Hour)
	if sealed, err := sendOnce(t, restart(), out); !sealed || err != nil {
		t.Fatalf("after a restart with DNS down: sealed %v, %v", sealed, err)
	}
	if w.fetches != fetches {
		t.Fatalf("policy fetched %d times, want %d", w.fetches, fetches)
	}
	// The same TXT id after a restart needs no new fetch.
	r3 := w.resolver(&now)
	r3.Keep = dir
	if _, err := r3.Lookup(context.Background(), "b.example"); err != nil || w.fetches != fetches {
		t.Fatalf("same TXT id after a restart: %v, %d fetches", err, w.fetches)
	}
	// Past max_age the kept policy is not used.
	now = t0.Add(25 * time.Hour)
	if sealed, err := sendOnce(t, restart(), out); sealed || err != nil {
		t.Fatalf("kept policy past max_age: sealed %v, %v", sealed, err)
	}
	// A clock that is far behind at boot does not throw kept files away.
	p := filepath.Join(dir, "b.example.txt")
	if _, ok := restart().Resolver.(*Resolver).loadKept("b.example", t0.Add(-48*time.Hour)); ok {
		t.Fatal("a kept policy from the future was used")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("kept file removed: %v", err)
	}
	// A file that was changed on disk is not used: it must parse and be
	// signed. (Anyone who can write this folder can also read the sealing
	// keys beside it, so the folder itself is the boundary.)
	now = t0.Add(26 * time.Hour)
	if _, err := r3.Lookup(WithKeep(context.Background()), "b.example"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	os.WriteFile(p, bytes.Replace(b, []byte("seal-key:"), []byte("seal-key: x"), 1), 0o600)
	if _, ok := restart().Resolver.(*Resolver).loadKept("b.example", now); ok {
		t.Fatal("a changed kept policy was loaded")
	}
	// A file for another domain under this name is not used.
	other := NewPolicy("c.example", lineKey(t), []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour).Marshal()
	os.WriteFile(p, append(fmt.Appendf(nil, "fetched: %d\nid: x\n", now.Unix()), other...), 0o600)
	if _, ok := restart().Resolver.(*Resolver).loadKept("b.example", now); ok {
		t.Fatal("a kept policy for another domain was loaded")
	}
	// A very long name is kept under its hash.
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + ".example"
	if path := r3.keptPath(long); len(filepath.Base(path)) > 100 {
		t.Fatalf("long name kept as %s", filepath.Base(path))
	}
}
