package safenet

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublicRefusesEveryNonGlobalRange(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "fe80::1", "100.64.0.1", "fc00::1", "fd12::1",
		"0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "192.0.2.1", "2001:db8::1",
	} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counted as public", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counted as not public", s)
		}
	}
}

func TestClientRefusesALoopbackServer(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	_, err := Client(5 * time.Second).Do(req)
	if !errors.Is(err, ErrNotPublic) {
		t.Fatalf("err = %v, want ErrNotPublic", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the loopback server got %d requests", hits.Load())
	}
}

func TestClientFollowsNoRedirect(t *testing.T) {
	c := Client(time.Second)
	if err := c.CheckRedirect(&http.Request{}, nil); !errors.Is(err, ErrRedirect) {
		t.Fatalf("CheckRedirect = %v, want ErrRedirect", err)
	}
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("the client uses a proxy, which would hide the dialled address")
	}
}

// A NAT64 address is judged by the IPv4 address it holds (RFC 6052).
func TestNAT64IsJudgedByItsIPv4Address(t *testing.T) {
	for a, want := range map[string]bool{
		"64:ff9b::808:808":   true,  // 8.8.8.8
		"64:ff9b::7f00:1":    false, // 127.0.0.1
		"64:ff9b::a00:1":     false, // 10.0.0.1
		"64:ff9b::a9fe:a9fe": false, // 169.254.169.254
	} {
		if got := Public(netip.MustParseAddr(a)); got != want {
			t.Errorf("Public(%s) = %v, want %v", a, got, want)
		}
	}
}

// IPv6 forms that carry a loopback, private or metadata IPv4 address, and
// the other ranges the IANA special-purpose registries mark as not globally
// reachable, are not public.
func TestEmbeddedIPv4AndSpecialPurposeRangesAreNotPublic(t *testing.T) {
	for _, s := range []string{
		"::7f00:1",         // IPv4-compatible 127.0.0.1 (RFC 4291 section 2.5.5.1)
		"::a9fe:a9fe",      // IPv4-compatible 169.254.169.254
		"::ffff:10.0.0.1",  // IPv4-mapped
		"2002:7f00:1::1",   // 6to4 of 127.0.0.1 (RFC 3056, deprecated by RFC 7526)
		"2002:808:808::1",  // 6to4 of a public address: 6to4 is not used for servers
		"2001:0:7f00:1::",  // Teredo (RFC 4380)
		"64:ff9b:1::a00:1", // local-use NAT64 (RFC 8215)
		"64:ff9b::7f00:1",  // well-known NAT64 of 127.0.0.1
		"192.88.99.1",      // 6to4 relay anycast (RFC 7526)
		"2001:2::1",        // benchmarking (RFC 5180)
		"2001:10::1",       // ORCHID (RFC 4843)
		"2001:20::1",       // ORCHIDv2 (RFC 7343)
		"3fff::1",          // documentation (RFC 9637)
		"5f00::1",          // SRv6 SIDs (RFC 9602)
		"100::1",           // discard-only (RFC 6666)
		"100:0:0:1::1",     // dummy prefix (IANA IPv6 special-purpose registry)
		"fec0::1",          // site-local, deprecated (RFC 3879)
		"4000::1",          // not in the global unicast space 2000::/3
		"::",               // unspecified
	} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counted as public", s)
		}
	}
	for _, s := range []string{"2a00:1450:4001::1", "2001:4860:4860::8888", "64:ff9b::808:808", "192.31.196.1"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counted as not public", s)
		}
	}
}
