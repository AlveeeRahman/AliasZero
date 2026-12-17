// Package ratelimit is a small token bucket per key, for limits per source
// address. It keeps at most MaxKeys buckets, so a flood of new addresses
// cannot grow it without bound: when it is full, buckets that have filled up
// again are dropped first (they hold no state), then any others. Dropping a
// bucket only ever makes the limit looser for that key, never stricter.
package ratelimit

import (
	"net/netip"
	"sync"
	"time"
)

// DefaultMaxKeys is MaxKeys when it is zero.
const DefaultMaxKeys = 50000

// Limiter gives each key Burst tokens, refilled at Rate tokens per second.
// The zero value is not usable: set Rate and Burst.
type Limiter struct {
	Rate    float64 // tokens per second
	Burst   float64 // most tokens a key can hold
	MaxKeys int
	Now     func() time.Time

	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (l *Limiter) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// get returns key's bucket, refilled to now. It holds l.mu.
func (l *Limiter) get(key string, now time.Time) *bucket {
	if l.m == nil {
		l.m = map[string]*bucket{}
	}
	b, ok := l.m[key]
	if !ok {
		max := l.MaxKeys
		if max <= 0 {
			max = DefaultMaxKeys
		}
		if len(l.m) >= max {
			l.evict(now, max)
		}
		b = &bucket{tokens: l.Burst, last: now}
		l.m[key] = b
		return b
	}
	if d := now.Sub(b.last).Seconds(); d > 0 {
		b.tokens = min(l.Burst, b.tokens+d*l.Rate)
	}
	b.last = now
	return b
}

func (l *Limiter) evict(now time.Time, max int) {
	for k, b := range l.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.Rate >= l.Burst {
			delete(l.m, k)
		}
	}
	for k := range l.m {
		if len(l.m) < max {
			return
		}
		delete(l.m, k)
	}
}

// Allow takes a token for key and reports whether there was one.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.get(key, l.now())
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Empty reports whether key has no token left, without taking one.
func (l *Limiter) Empty(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.m[key]; !ok {
		return false
	}
	return l.get(key, l.now()).tokens < 1
}

// Len is how many keys are held (tests).
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

// Key is the key for a source address: the address itself for IPv4, and its
// /64 for IPv6, since one host is usually given a whole /64 and could
// otherwise change address for every request.
func Key(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		p, err := a.Prefix(64)
		if err == nil {
			return p.String()
		}
	}
	return a.String()
}
