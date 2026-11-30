package server

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Connections that send a junk signature and then stall must not keep a
// validly signed post out. Before the fix, 8 of them made it answer busy, and
// the Worker then sent customer mail around the relay.
func TestSlowUnsignedPostsCannotKeepSignedMailOut(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	fr := &fakeRelay{}
	s := &Server{Secret: secret, Relay: fr, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(s.Routes())
	defer ts.Close()

	now := strconv.FormatInt(time.Now().Unix(), 10)
	for i := 0; i < 40; i++ {
		c, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST /inbound HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\nX-AliasZero-Timestamp: %s\r\nX-AliasZero-From: a@b.example\r\nX-AliasZero-To: support@buildforpeople.dev\r\nX-AliasZero-Signature: %s\r\n\r\npartial", now, strings.Repeat("0", 64))
	}
	time.Sleep(200 * time.Millisecond)

	body := "From: jane@customer.example\r\n\r\nhi\r\n"
	req, _ := http.NewRequest("POST", ts.URL+"/inbound", strings.NewReader(body))
	req.Header.Set("X-AliasZero-Timestamp", now)
	req.Header.Set("X-AliasZero-From", "jane@customer.example")
	req.Header.Set("X-AliasZero-To", "support@buildforpeople.dev")
	req.Header.Set("X-AliasZero-Signature", Sign(secret, now, "jane@customer.example", "support@buildforpeople.dev", []byte(body)))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || fr.calls != 1 {
		t.Fatalf("signed post got %d, relay calls %d", res.StatusCode, fr.calls)
	}
}

// A real flood of unsigned data still gets a busy answer instead of
// unbounded memory.
func TestTheUnsignedBodyBudgetAnswersBusyWhenFull(t *testing.T) {
	s := &Server{Secret: []byte(strings.Repeat("k", 32)), Relay: &fakeRelay{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.init()
	s.held = UnverifiedBytes
	res := post(t, s, time.Now(), func(ts, body string) string { return strings.Repeat("0", 64) }, "x")
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" {
		t.Fatalf("got %d", res.StatusCode)
	}
	s.held = 0
	res = post(t, s, time.Now(), func(ts, body string) string { return strings.Repeat("0", 64) }, "x")
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after the budget frees, a bad signature gets %d", res.StatusCode)
	}
	if s.held != 0 {
		t.Fatalf("budget not given back: %d", s.held)
	}
}
