package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/pipe"
)

// After a.example replaces its Line key, a server that holds the old one
// in its cache looks the key up again once and takes the new key.
func TestLineAcceptTakesANewlyPublishedKey(t *testing.T) {
	key := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	oldKey, newKey := key(), key()
	txt := map[string][]string{}
	policy := map[string][]byte{}
	publish := func(k ed25519.PrivateKey) {
		b := pipe.NewPolicy("a.example", k, nil, 24*time.Hour).Marshal()
		txt[pipe.SignalName("a.example")] = []string{pipe.Signal(b)}
		policy["a.example"] = b
	}
	publish(oldKey)
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	r := &pipe.Resolver{
		LookupTXT: func(_ context.Context, n string) ([]string, error) {
			if v, ok := txt[n]; ok {
				return v, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: n, IsNotFound: true}
		},
		Fetch: func(_ context.Context, d string) ([]byte, error) { return policy[d], nil },
		Now:   func() time.Time { return now },
	}
	accept := (&pipeRun{res: r}).lineAccept()
	pin := func(k ed25519.PrivateKey) string { return pipe.PinOfKey(k.Public().(ed25519.PublicKey)) }
	if !accept(context.Background(), "a.example", pin(oldKey)) {
		t.Fatal("old key while published: refused")
	}
	publish(newKey)
	now = now.Add(time.Minute)
	if !accept(context.Background(), "a.example", pin(newKey)) {
		t.Fatal("newly published key refused while the old one is cached")
	}
	if accept(context.Background(), "a.example", pin(key())) {
		t.Fatal("a key a.example never published was taken")
	}
}
