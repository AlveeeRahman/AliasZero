package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// A flood of half-open connections from one source must not use up the
// relay's file handles: past its share, a source's new connections are
// closed at once, while /healthz from this host still answers.
func TestAConnectionFloodFromOneSourceLeavesHealthzAnswering(t *testing.T) {
	ln, err := Listen("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	srv := NewHTTPServer("", mux, nil)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()

	flood := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: time.Second}
	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			c.Close()
		}
	})
	open := 0
	for i := 0; i < MaxConnsPerSource+40; i++ {
		c, err := flood.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		// Half a request, never finished.
		io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n")
		held = append(held, c)
	}
	time.Sleep(200 * time.Millisecond)
	for _, c := range held {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err != nil && err != io.EOF {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				open++ // still held open by the server
			}
		}
	}
	if open > MaxConnsPerSource {
		t.Fatalf("one source holds %d connections, want at most %d", open, MaxConnsPerSource)
	}
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz during the flood: %v %v", resp, err)
	}
}

// The header timeout stays short, so a half-sent request holds its handle
// only briefly.
func TestHeaderAndIdleTimeoutsAreTight(t *testing.T) {
	srv := NewHTTPServer("", http.NewServeMux(), nil)
	if srv.ReadHeaderTimeout > 5*time.Second || srv.IdleTimeout > 30*time.Second {
		t.Fatalf("header timeout %v, idle timeout %v", srv.ReadHeaderTimeout, srv.IdleTimeout)
	}
}
