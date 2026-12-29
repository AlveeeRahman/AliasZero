package server

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/ratelimit"
)

// final-fwd row 24: four addresses with 16 slow connections each filled
// the places of their IPv4 /24, and every other client in that /24 was
// refused for as long as they were held. The network still gets no more
// than its places, but a neighbour that holds few connections takes one
// from the source that holds the most, and the busy source can't take it
// back.
func TestR5ANeighbourInABusyNetworkStillGetsIn(t *testing.T) {
	cases := []struct {
		name       string
		busy       func(i int) string
		neighbours []string
	}{
		{"IPv4 /24", func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) },
			[]string{"198.51.100.200", "198.51.100.201", "198.51.100.202"}},
		{"IPv6 /64s in one /48", func(i int) string { return fmt.Sprintf("[2001:db8:5:%x::1]", i) },
			[]string{"[2001:db8:5:ff00::1]", "[2001:db8:5:ff01::7]", "[2001:db8:5:ff02::9]"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := &fakeListener{conns: make(chan net.Conn, 4)}
			l := limitListener(in, MaxConns, MaxConnsPerSource, nil)
			busy := perNetwork(MaxConnsPerSource) / MaxConnsPerSource
			for i := 0; i < busy; i++ {
				for j := 0; j < MaxConnsPerSource; j++ {
					if !admitted(t, l, in, fmt.Sprintf("%s:%d", tc.busy(i), 1000+j)) {
						t.Fatalf("busy source %d connection %d refused before the network was full", i, j)
					}
				}
			}
			for k, nb := range tc.neighbours {
				if !admitted(t, l, in, fmt.Sprintf("%s:%d", nb, 5000+k)) {
					t.Errorf("neighbour %s was refused while others in its network held every place", nb)
				}
			}
			// The busy sources open again, as the attacker reopens every
			// few seconds: they must not push the neighbours back out.
			for i := 0; i < busy; i++ {
				for j := 0; j < 4; j++ {
					_ = admitted(t, l, in, fmt.Sprintf("%s:%d", tc.busy(i), 3000+j))
				}
			}
			cl := l.(*connLimiter)
			cl.mu.Lock()
			defer cl.mu.Unlock()
			for _, cs := range cl.nets {
				if len(cs) > perNetwork(MaxConnsPerSource) {
					t.Errorf("one network holds %d connections, more than its %d places", len(cs), perNetwork(MaxConnsPerSource))
				}
			}
			for _, nb := range tc.neighbours {
				a, _ := remoteAddr(nb + ":1")
				if n := cl.by[ratelimit.Key(a)]; n != 1 {
					t.Errorf("neighbour %s holds %d connections after the busy sources opened again, want 1", nb, n)
				}
			}
		})
	}
}

// The same behind the trusted proxy: four clients in one /24 with as many
// slow posts as they may each send filled that network's requests, and a
// neighbour in the /24 got 503. The neighbour's request now takes the
// place of the busiest client's oldest post that is still sending its
// body, and that post is cut off.
func TestR5ANeighbourBehindTheProxyStillGetsIn(t *testing.T) {
	s := &Server{Secret: []byte(strings.Repeat("k", 32)), Relay: &fakeRelay{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	ln, err := Listen("127.0.0.1:0", s.TrustedProxies)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewHTTPServer("", s.Routes(), nil)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()
	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			c.Close()
		}
	})
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	slowPost := func(xff string) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return
		}
		fmt.Fprintf(c, "POST /inbound HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: %s\r\nX-AliasZero-Timestamp: %s\r\nX-AliasZero-From: x@attacker.example\r\n"+
			"X-AliasZero-To: support@example.com\r\nX-AliasZero-Signature: %s\r\nContent-Length: 100000\r\n\r\nx", xff, ts, strings.Repeat("0", 64))
		held = append(held, c)
	}
	busy := perNetwork(MaxRequestsPerClient) / MaxRequestsPerClient
	for i := 0; i < busy; i++ {
		for j := 0; j < MaxRequestsPerClient; j++ {
			slowPost(fmt.Sprintf("203.0.113.%d", i+1))
		}
	}
	time.Sleep(500 * time.Millisecond)
	get := func(xff string) int {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return 0
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: "+xff+"\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get("203.0.113.200"); code != 200 {
		t.Errorf("a neighbour in the busy /24 behind the proxy got %d", code)
	}
	if code := get("[2001:db8:9::1]"); code != 200 {
		t.Errorf("a client in another network got %d", code)
	}
	// A slow post of the neighbour's own keeps its place when the busy
	// clients send more.
	slowPost("203.0.113.201")
	time.Sleep(200 * time.Millisecond)
	for i := 0; i < busy; i++ {
		for j := 0; j < 4; j++ {
			slowPost(fmt.Sprintf("203.0.113.%d", i+1))
		}
	}
	time.Sleep(500 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, c := range s.proxiedNets {
		if c > perNetwork(MaxRequestsPerClient) {
			t.Errorf("%s holds %d requests", n, c)
		}
	}
	if n := s.inFlight["203.0.113.201"]; n != 1 {
		t.Errorf("the neighbour's slow post: %d under way, want 1", n)
	}
}

// When the pool for clients behind the proxy is full and the asking
// client's network is not, the place comes from the network that holds
// the most, from its busiest client, and only from a request still sending
// its body.
func TestR5AFullProxyPoolGivesUpThePlaceOfTheBusiestNetwork(t *testing.T) {
	s := &Server{proxiedNets: map[string]int{}, proxiedReqs: map[string][]*proxiedReq{}}
	cut := 0
	add := func(key, n string, sending bool) *proxiedReq {
		q := &proxiedReq{key: key, net: n, body: &bodyRead{}, cut: func() { cut++ }}
		if !sending {
			q.body.done.Store(true)
		}
		s.addPooled(q)
		return q
	}
	handled := add("192.0.2.1", "192.0.2.0/24", false) // oldest, already handled
	add("192.0.2.2", "192.0.2.0/24", true)
	slow := add("192.0.2.1", "192.0.2.0/24", true)
	add("192.0.2.1", "192.0.2.0/24", true)
	add("198.51.100.7", "198.51.100.0/24", true)
	s.proxiedPool = MaxProxiedRequests
	v := s.proxiedVictim(&proxiedReq{key: "203.0.113.9", net: "203.0.113.0/24"})
	if v != slow {
		t.Fatalf("victim %+v, want the busiest client's oldest request still sending (not %+v)", v, handled)
	}
	// A network that holds no more than the asker's would after it got in
	// gives nothing up.
	if v := s.proxiedVictim(&proxiedReq{key: "198.51.100.8", net: "198.51.100.0/24"}); v != slow {
		t.Fatalf("from a smaller network: %+v", v)
	}
	if v := s.proxiedVictim(&proxiedReq{key: "192.0.2.2", net: "192.0.2.0/24"}); v != slow {
		t.Fatalf("from inside the busy network: %+v", v)
	}
	if v := s.proxiedVictim(&proxiedReq{key: "192.0.2.1", net: "192.0.2.0/24"}); v != nil {
		t.Fatalf("the busiest client took a place from itself: %+v", v)
	}
}
