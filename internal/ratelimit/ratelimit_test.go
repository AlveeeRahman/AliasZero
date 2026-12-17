package ratelimit

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestAllowRefillsAtRate(t *testing.T) {
	now := time.Unix(1000, 0)
	l := &Limiter{Rate: 1, Burst: 3, Now: func() time.Time { return now }}
	for i := 0; i < 3; i++ {
		if !l.Allow("a") {
			t.Fatalf("token %d refused", i)
		}
	}
	if l.Allow("a") || !l.Empty("a") {
		t.Fatal("fourth token given")
	}
	if !l.Allow("b") {
		t.Fatal("another key shares the bucket")
	}
	now = now.Add(time.Second)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("refill is not one token per second")
	}
	if l.Empty("never-seen") {
		t.Fatal("an unknown key is reported empty")
	}
}

func TestKeysAreBounded(t *testing.T) {
	now := time.Unix(1000, 0)
	l := &Limiter{Rate: 0.001, Burst: 2, MaxKeys: 100, Now: func() time.Time { return now }}
	for i := 0; i < 10000; i++ {
		l.Allow(fmt.Sprint(i))
	}
	if n := l.Len(); n > 100 {
		t.Fatalf("%d keys held, want at most 100", n)
	}
}

func TestKeyGroupsIPv6By64(t *testing.T) {
	a := Key(netip.MustParseAddr("2001:db8:1:2:aaaa::1"))
	b := Key(netip.MustParseAddr("2001:db8:1:2:bbbb::2"))
	c := Key(netip.MustParseAddr("2001:db8:1:3::1"))
	if a != b || a == c {
		t.Fatalf("keys %q %q %q", a, b, c)
	}
	if Key(netip.MustParseAddr("::ffff:192.0.2.1")) != "192.0.2.1" {
		t.Fatal("a mapped IPv4 address is not keyed as IPv4")
	}
}
