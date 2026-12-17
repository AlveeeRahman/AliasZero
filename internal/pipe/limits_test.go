package pipe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
)

// Domains come from the envelope of mail anyone can send over Line, so a
// name that is not a host name never reaches DNS or a policy URL.
func TestLookupRefusesNamesThatAreNotHostNames(t *testing.T) {
	asked := 0
	r := &Resolver{
		LookupTXT: func(context.Context, string) ([]string, error) { asked++; return nil, nil },
		Fetch: func(context.Context, string) ([]byte, error) {
			t.Fatal("policy fetched")
			return nil, nil
		},
	}
	for _, d := range []string{"", "localhost", "evil.example/x?", "a\r\nb.example", "127.0.0.1:80", "-a.example", "a-.example", "a..example", "exämple.example", "x@y.example"} {
		if _, err := r.Lookup(context.Background(), d); !errors.Is(err, ErrBadDomain) || !errors.Is(err, ErrNotPublished) {
			t.Errorf("%q: %v", d, err)
		}
	}
	if asked != 0 {
		t.Fatalf("DNS asked %d times", asked)
	}
	if _, err := r.Lookup(context.Background(), "Mail.Example."); !errors.Is(err, ErrNotPublished) || errors.Is(err, ErrBadDomain) || asked != 1 {
		t.Fatalf("a real name: %v, asked %d", err, asked)
	}
}

// A stream of made-up domains can't grow the cache without bound.
func TestTheCacheIsBounded(t *testing.T) {
	r := &Resolver{LookupTXT: func(context.Context, string) ([]string, error) {
		return nil, &net.DNSError{IsNotFound: true}
	}}
	for i := 0; i < MaxCacheEntries+500; i++ {
		if _, err := r.Lookup(context.Background(), fmt.Sprintf("d%d.example", i)); !errors.Is(err, ErrNotPublished) {
			t.Fatal(err)
		}
	}
	if n := r.cached(); n > MaxCacheEntries {
		t.Fatalf("%d domains cached, want at most %d", n, MaxCacheEntries)
	}
}
