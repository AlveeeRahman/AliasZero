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
)

// workerPost writes a whole, signed POST /inbound on c, as the Worker
// sends it through the proxy, and returns the status code.
func workerPost(t *testing.T, addr string, secret []byte, xff string) int {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Logf("dial: %v", err)
		return 0
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	body := "From: jane@customer.example\r\n\r\nhi\r\n"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	fmt.Fprintf(c, "POST /inbound HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: %s\r\nX-AliasZero-Timestamp: %s\r\nX-AliasZero-From: jane@customer.example\r\n"+
		"X-AliasZero-To: support@example.com\r\nX-AliasZero-Signature: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", xff, ts, sig, len(body), body)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Logf("read: %v", err)
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// r3-mail D: behind the trusted proxy the per-client limit went by /64 or
// address, with no limit per network and no total, so 70 IPv6 /64s with 32
// slow posts each took every place: the health check and the Worker's
// post both failed. Clients behind the proxy now share a total below the
// listener's, are grouped by /24 and /48 like direct clients, and a client
// whose signed post passed keeps a reserve the others can't use.
func TestR4ManyClientsBehindTheProxyCantTakeEverySlot(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	s := &Server{Secret: secret, Relay: &fakeRelay{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	ln, err := Listen("127.0.0.1:0", s.TrustedProxies)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewHTTPServer("", s.Routes(), nil)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()
	const worker = "198.51.100.10"
	if code := workerPost(t, addr, secret, worker); code != 200 {
		t.Fatalf("the Worker's first post: %d", code)
	}
	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			c.Close()
		}
	})
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	for i := 0; i < 70; i++ {
		for j := 0; j < MaxRequestsPerClient; j++ {
			c, err := net.DialTimeout("tcp", addr, time.Second)
			if err != nil {
				continue
			}
			fmt.Fprintf(c, "POST /inbound HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 2001:db8:%x:%x::1\r\nX-AliasZero-Timestamp: %s\r\n"+
				"X-AliasZero-From: x@attacker.example\r\nX-AliasZero-To: support@example.com\r\nX-AliasZero-Signature: %s\r\nContent-Length: 100000\r\n\r\nx",
				i, j%4, ts, strings.Repeat("0", 64))
			held = append(held, c)
		}
	}
	time.Sleep(900 * time.Millisecond)
	cl := ln.(*connLimiter)
	cl.mu.Lock()
	open := cl.open
	cl.mu.Unlock()
	t.Logf("held %d, open at the server %d", len(held), open)
	c, err := net.DialTimeout("tcp", addr, time.Second)
	code := 0
	if err == nil {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
			code = resp.StatusCode
			resp.Body.Close()
		}
		c.Close()
	}
	if code != 200 {
		t.Errorf("health check from the proxy itself during the hold: %d", code)
	}
	if code := workerPost(t, addr, secret, worker); code != 200 {
		t.Errorf("the Worker's post during the hold: %d", code)
	}
}

// Clients behind the proxy in one IPv6 /48 (or IPv4 /24) share one count,
// as direct clients do.
func TestR4ClientsBehindTheProxyAreGroupedByNetwork(t *testing.T) {
	s := &Server{Secret: []byte(strings.Repeat("k", 32)), Relay: &fakeRelay{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	ln, err := Listen("127.0.0.1:0", s.TrustedProxies)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewHTTPServer("", s.Routes(), nil)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			c.Close()
		}
	})
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	for _, xff := range []func(i int) string{
		func(i int) string { return fmt.Sprintf("2001:db8:7:%x::1", i) }, // ten /64s in one /48
		func(i int) string { return fmt.Sprintf("203.0.113.%d", i+1) },   // ten addresses in one /24
	} {
		for i := 0; i < 10; i++ {
			for j := 0; j < MaxRequestsPerClient; j++ {
				c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
				if err != nil {
					continue
				}
				fmt.Fprintf(c, "POST /inbound HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: %s\r\nX-AliasZero-Timestamp: %s\r\nX-AliasZero-From: x@attacker.example\r\n"+
					"X-AliasZero-To: support@example.com\r\nX-AliasZero-Signature: %s\r\nContent-Length: 100000\r\n\r\nx", xff(i), ts, strings.Repeat("0", 64))
				held = append(held, c)
			}
		}
	}
	time.Sleep(900 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.proxiedNets) != 2 {
		t.Errorf("networks counted: %v", s.proxiedNets)
	}
	for n, c := range s.proxiedNets {
		if c > perNetwork(MaxRequestsPerClient) {
			t.Errorf("%s holds %d requests", n, c)
		}
	}
}
