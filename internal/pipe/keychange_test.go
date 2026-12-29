package pipe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// After a.example replaces its Line key and publishes the new policy, b
// still holds the old one in its cache. A's genuine mail, signed with the
// new key, must not bounce: b looks the key up again once, past its cache,
// and takes the mail when the fresh key checks. A signature that checks
// with neither key gets a temporary answer, never a permanent one.
func TestNewLineKeyIsLookedUpAgainNotBounced(t *testing.T) {
	now := t0
	aOld, aNew, attacker, bLine := lineKey(t), lineKey(t), lineKey(t), lineKey(t)
	bSeal := sealKey(t, t0)
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "a.example", NewPolicy("a.example", aOld, nil, 24*time.Hour))
	publish(w, "b.example", NewPolicy("b.example", bLine, []*SealPublic{bSeal.Public}, 24*time.Hour))
	out := &capture{}
	s := &Sealer{Next: out, Resolver: w.resolver(&now), Signer: aOld, Now: func() time.Time { return now }}
	keys := Keys{Dir: t.TempDir()}
	if err := keys.Add(bSeal); err != nil {
		t.Fatal(err)
	}
	got := &capture{}
	o := &Opener{Next: got, Keys: keys, Resolver: w.resolver(&now), Domain: "b.example", Now: func() time.Time { return now }}
	send := func() (relay.Result, error) {
		t.Helper()
		out.raw = nil
		if err := s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg)); err != nil || out.raw == nil {
			t.Fatalf("send: %v", err)
		}
		return o.Handle(context.Background(), "x", "you@b.example", out.raw)
	}
	if res, err := send(); err != nil || res != relay.Forwarded {
		t.Fatalf("with the old key: %v %v", res, err)
	}
	// a.example replaces its Line key and publishes it.
	publish(w, "a.example", NewPolicy("a.example", aNew, nil, 24*time.Hour))
	s.Signer = aNew
	now = t0.Add(time.Minute)
	if res, err := send(); err != nil || res != relay.Forwarded {
		t.Fatalf("genuine mail with the new key while b holds the old one: %v %v (want it taken)", res, err)
	}
	// A key a.example never published.
	s.Signer = attacker
	now = t0.Add(2 * time.Minute)
	_, err := send()
	var rj relay.Rejected
	if err == nil || errors.As(err, &rj) {
		t.Fatalf("signature by an unpublished key: %v (want a temporary error)", err)
	}
}

// Recheck asks DNS again at most once a minute for a domain, so a stream of
// wrong keys can't make this server ask DNS and fetch the policy without
// end. In between it gives the cached answer.
func TestRecheckIsRateLimited(t *testing.T) {
	now := t0
	w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
	publish(w, "a.example", NewPolicy("a.example", lineKey(t), nil, 24*time.Hour))
	r := w.resolver(&now)
	asked := 0
	look := r.LookupTXT
	r.LookupTXT = func(ctx context.Context, n string) ([]string, error) { asked++; return look(ctx, n) }
	if _, err := r.Lookup(context.Background(), "a.example"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := r.Recheck(context.Background(), "A.Example."); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 2 {
		t.Fatalf("TXT asked %d times, want twice (one lookup, one recheck)", asked)
	}
	now = t0.Add(61 * time.Second)
	if _, err := r.Recheck(context.Background(), "a.example"); err != nil || asked != 3 {
		t.Fatalf("a minute later: %v, asked %d", err, asked)
	}
}

// Without DANE a kept policy is replaced by a new one whose Line key is
// different, as in MTA-STS (RFC 8461): a real key change must go through.
// The change then rests on the HTTPS certificate alone, so it is logged as
// a warning and the owner gets one note. With DANE vouching for the new
// key, nothing is said.
func TestPolicyKeyChangeWithoutDANEIsReported(t *testing.T) {
	for _, withDANE := range []bool{false, true} {
		now := t0
		oldKey, newKey := lineKey(t), lineKey(t)
		w := &world{txt: map[string][]string{}, policy: map[string][]byte{}, srv: map[string][]*net.SRV{}}
		publish(w, "b.example", NewPolicy("b.example", oldKey, []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour))
		r := w.resolver(&now)
		var logs bytes.Buffer
		r.Log = slog.New(slog.NewTextHandler(&logs, nil))
		var notes []string
		r.Notify = func(_ context.Context, kind, subject, text string) {
			notes = append(notes, kind+"|"+subject+"|"+text)
		}
		if _, err := r.Lookup(context.Background(), "b.example"); err != nil {
			t.Fatal(err)
		}
		publish(w, "b.example", NewPolicy("b.example", newKey, []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour))
		if withDANE {
			r.DANE = &DNSSEC{Server: splitDNS(t, true, true, "line.b.example.", tlsaData(t, PinOfKey(newKey.Public().(ed25519.PublicKey))))}
		}
		now = t0.Add(2 * time.Hour)
		tr, err := r.Lookup(context.Background(), "b.example")
		if err != nil || tr.Seal == nil || !tr.LineKey.Equal(newKey.Public()) {
			t.Fatalf("DANE %v: the real key change did not go through: %+v %v", withDANE, tr, err)
		}
		warned := strings.Contains(logs.String(), "level=WARN") && strings.Contains(logs.String(), "without DANE")
		switch {
		case !withDANE && (!warned || len(notes) != 1 || !strings.Contains(notes[0], "b.example")):
			t.Fatalf("no DANE: warned %v, notes %q\n%s", warned, notes, logs.String())
		case withDANE && (warned || len(notes) != 0):
			t.Fatalf("with DANE: warned %v, notes %q", warned, notes)
		}
		if !withDANE && strings.Contains(notes[0], "@") {
			t.Fatalf("the note holds an address: %q", notes[0])
		}
	}
}
