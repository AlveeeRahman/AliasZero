package pipe

import (
	"context"
	"errors"
	"net"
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
