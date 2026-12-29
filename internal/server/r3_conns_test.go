package server

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeListener hands out connections from the given remote addresses, so
// the caps can be checked without thousands of real sockets.
type fakeListener struct {
	conns chan net.Conn
}

func (l *fakeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l *fakeListener) Close() error   { return nil }
func (l *fakeListener) Addr() net.Addr { return &net.TCPAddr{} }

type fakeConn struct {
	net.Conn
	remote string
	mu     sync.Mutex
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr {
	ap := netip.MustParseAddrPort(c.remote)
	return net.TCPAddrFromAddrPort(ap)
}
func (c *fakeConn) Close() error { c.mu.Lock(); c.closed = true; c.mu.Unlock(); return nil }
func (c *fakeConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// admitted offers one connection from remote and reports whether the
// limiter let it through.
func admitted(t *testing.T, l net.Listener, in *fakeListener, remote string) bool {
	t.Helper()
	c := &fakeConn{remote: remote}
	in.conns <- c
	probe := &fakeConn{remote: "127.0.0.1:1"} // always admitted: tells a refusal apart from a wait
	in.conns <- probe
	got, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if lc := got.(*limitedConn); lc.Conn == c {
		// The probe is still queued: take it and give its place back.
		p, _ := l.Accept()
		p.Close()
		return true
	}
	got.Close()
	if !c.isClosed() {
		t.Fatal("a refused connection was not closed")
	}
	return false
}

// r2-surface 1: 32 outside addresses with 64 slow connections each filled
// the total cap and every other outside client was refused. A new outside
// client must still get in when many sources, even many networks, hold all
// they may.
func TestR3ManySourcesCantLockOutANewClient(t *testing.T) {
	cases := map[string]func(i, j int) string{
		"32 addresses in one /24": func(i, j int) string { return fmt.Sprintf("10.0.0.%d:%d", i%32+1, 1000+j) },
		"one address in each of many /24s": func(i, j int) string {
			return fmt.Sprintf("10.%d.%d.1:%d", i/250, i%250, 1000+j)
		},
		"many /64s in one /48": func(i, j int) string { return fmt.Sprintf("[2001:db8:1:%x::1]:%d", i, 1000+j) },
	}
	for name, addr := range cases {
		in := &fakeListener{conns: make(chan net.Conn, 4)}
		l := limitListener(in, MaxConns, MaxConnsPerSource, nil)
		for i := 0; i < 400; i++ {
			for j := 0; j < 64; j++ {
				_ = admitted(t, l, in, addr(i, j))
			}
		}
		if !admitted(t, l, in, "192.0.2.10:5000") {
			t.Errorf("%s: a new outside client was locked out", name)
		}
		if !admitted(t, l, in, "[2001:db8:ffff::1]:5000") {
			t.Errorf("%s: a new IPv6 client was locked out", name)
		}
	}
}

// r2-surface 2: one client behind the trusted proxy, sending request
// bodies slowly, took every connection, the proxy's reserve too, so the
// Worker's post and the health check failed. A client behind the proxy is
// held to its own share of requests, and other clients and the health
// check still get through.
func TestR3OneClientBehindTheProxyCantTakeEverySlot(t *testing.T) {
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
	refused := 0
	for i := 0; i < MaxConns+localReserve+50; i++ {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			refused++
			continue
		}
		fmt.Fprintf(c, "POST /inbound HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 198.51.100.200\r\nContent-Length: 100000\r\n\r\nx")
		held = append(held, c)
	}
	// A refused post gets its whole answer, and net/http then waits about
	// half a second before it closes, so the client reads the answer
	// instead of a reset.
	time.Sleep(900 * time.Millisecond)
	cl := ln.(*connLimiter)
	cl.mu.Lock()
	t.Logf("held %d, refused at dial %d, open at the server %d, in flight %v", len(held), refused, cl.open, s.inFlight)
	cl.mu.Unlock()
	get := func(xff string) int {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Logf("dial: %v", err)
			return 0
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		h := ""
		if xff != "" {
			h = "X-Forwarded-For: " + xff + "\r\n"
		}
		io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n"+h+"Connection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Logf("read: %v", err)
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(""); code != 200 {
		t.Errorf("health check from the proxy itself during the hold: %d", code)
	}
	if code := get("203.0.113.5"); code != 200 {
		t.Errorf("another client behind the proxy during the hold: %d", code)
	}
}

// r2-surface 3: a keep-alive connection that sends a request now and then
// was never closed. A connection is closed once it is old enough or has
// served enough requests.
func TestR3KeepAliveConnectionsAgeOut(t *testing.T) {
	old := MaxConnAge
	MaxConnAge = 300 * time.Millisecond
	t.Cleanup(func() { MaxConnAge = old })
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = NewHTTPServer("", mux, nil)
	ts.Start()
	defer ts.Close()
	c, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	closed := false
	for i := 0; i < 20 && !closed; i++ {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			closed = true
			break
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			closed = true
			break
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.Close {
			closed = true
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !closed {
		t.Error("a keep-alive connection was kept past its age")
	}
}

// r2-surface 5: the server takes the timestamp the clients take, 1 to 20
// ASCII digits, so a signed "+1800000000" is refused here as in every
// client.
func TestR3TheTimestampIsASCIIDigitsOnly(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	s := &Server{Secret: secret, Relay: &fakeRelay{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	now := time.Now().Unix()
	body := "From: jane@customer.example\r\n\r\nhi\r\n"
	for _, c := range []struct {
		ts   string
		want int
	}{
		{fmt.Sprint(now), http.StatusOK},
		{"+" + fmt.Sprint(now), http.StatusBadRequest},
		{"0" + fmt.Sprint(now), http.StatusOK},
	} {
		req := httptest.NewRequest("POST", "/inbound", strings.NewReader(body))
		req.Header.Set("X-AliasZero-Timestamp", c.ts)
		req.Header.Set("X-AliasZero-From", "jane@customer.example")
		req.Header.Set("X-AliasZero-To", "support@example.com")
		req.Header.Set("X-AliasZero-Signature", Sign(secret, c.ts, "jane@customer.example", "support@example.com", []byte(body)))
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("timestamp %q: got %d, want %d", c.ts, w.Code, c.want)
		}
	}
}
