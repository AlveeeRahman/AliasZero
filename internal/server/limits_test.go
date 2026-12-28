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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// signedPost builds a post from addr, signed with secret when sign is true.
func signedPost(secret []byte, now time.Time, addr, body string, sign bool) *http.Request {
	tsv := strconv.FormatInt(now.Unix(), 10)
	req := httptest.NewRequest("POST", "/inbound", strings.NewReader(body))
	req.RemoteAddr = addr
	req.Header.Set("X-AliasZero-Timestamp", tsv)
	req.Header.Set("X-AliasZero-From", "jane@customer.example")
	req.Header.Set("X-AliasZero-To", "support@example.com")
	sig := strings.Repeat("0", 64)
	if sign {
		sig = Sign(secret, tsv, "jane@customer.example", "support@example.com", []byte(body))
	}
	req.Header.Set("X-AliasZero-Signature", sig)
	return req
}

// A scanner that keeps guessing signatures gets 429 after FailBurst tries,
// but a signed post from the same address is still handled: the limit only
// counts failures and never refuses a request before its signature is
// checked. The Worker shares Cloudflare's addresses with everyone else's.
func TestFailedSignaturesAreLimitedButSignedMailIsNot(t *testing.T) {
	secret := newTestSecret()
	now := time.Unix(1_800_000_000, 0)
	fr := &fakeRelay{}
	s := &Server{Secret: secret, Relay: fr, Log: quietLog(), Now: func() time.Time { return now }}
	h := s.Routes()
	const scanner = "198.51.100.7:4000"
	for i := 0; i < FailBurst; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signedPost(secret, now, scanner, fmt.Sprint("x", i), false))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: status %d, want 401", i, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, signedPost(secret, now, scanner, "again", false))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("over the limit: status %d, want 429 with Retry-After", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, signedPost(secret, now, scanner, "From: jane@customer.example\r\n\r\nhi\r\n", true))
	if w.Code != http.StatusOK || fr.calls != 1 {
		t.Fatalf("signed post from the limited address: status %d, calls %d", w.Code, fr.calls)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, signedPost(secret, now, "203.0.113.5:1", "other", false))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("another address: status %d, want 401", w.Code)
	}
	// Refilled after a while.
	now = now.Add(time.Minute)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, signedPost(secret, now, scanner, "later", false))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("after a minute: status %d, want 401", w.Code)
	}
}

func TestBadMetricsTokensAreLimited(t *testing.T) {
	s := &Server{Secret: newTestSecret(), Relay: &fakeRelay{}, Log: quietLog(), MetricsToken: strings.Repeat("m", 32), Metrics: fakeMetrics{}}
	h := s.Routes()
	get := func(auth string) int {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	for i := 0; i < FailBurst; i++ {
		if c := get("Bearer wrong"); c != http.StatusUnauthorized {
			t.Fatalf("try %d: %d", i, c)
		}
	}
	if c := get("Bearer wrong"); c != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d, want 429", c)
	}
	if c := get("Bearer " + strings.Repeat("m", 32)); c != http.StatusOK {
		t.Fatalf("right token from the limited address: %d", c)
	}
}

func TestTheClientAddressComesOnlyFromATrustedProxy(t *testing.T) {
	req := func(remote string, xff ...string) *http.Request {
		r := httptest.NewRequest("GET", "/healthz", nil)
		r.RemoteAddr = remote
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		return r
	}
	plain := &Server{}
	proxied := &Server{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/8")}}
	cases := []struct {
		name    string
		s       *Server
		r       *http.Request
		key     string
		limited bool
	}{
		{"direct client", plain, req("198.51.100.7:1"), "198.51.100.7", true},
		{"forwarded header from an untrusted client is ignored", plain, req("198.51.100.7:1", "203.0.113.1"), "198.51.100.7", true},
		{"this host is not limited", plain, req("127.0.0.1:1", "203.0.113.1"), "", false},
		{"IPv6 loopback", plain, req("[::1]:1"), "", false},
		{"trusted proxy names the client", proxied, req("127.0.0.1:1", "203.0.113.1"), "203.0.113.1", true},
		{"a client cannot pick its own key", proxied, req("127.0.0.1:1", "192.0.2.99, 203.0.113.1"), "203.0.113.1", true},
		{"chained trusted proxies", proxied, req("127.0.0.1:1", "203.0.113.1, 10.1.2.3"), "203.0.113.1", true},
		{"two header lines", proxied, req("127.0.0.1:1", "192.0.2.99", "203.0.113.1"), "203.0.113.1", true},
		{"proxy with no header", proxied, req("127.0.0.1:1"), "", false},
		{"IPv6 client keyed by its /64", proxied, req("127.0.0.1:1", "2001:db8:1:2::77"), "2001:db8:1:2::/64", true},
		// A forwarded entry that does not read as one address, or a loopback
		// address that is no trusted proxy, must not lift the limit.
		{"proxy writes address and port", proxied, req("127.0.0.1:1", "203.0.113.9:5555"), "203.0.113.9", true},
		{"proxy writes a bracketed IPv6 address", proxied, req("127.0.0.1:1", "[2001:db8::1]:443"), "2001:db8::/64", true},
		{"an entry that is no address", proxied, req("127.0.0.1:1", "unknown"), "127.0.0.1", true},
		{"a trailing comma", proxied, req("127.0.0.1:1", "198.51.100.4,"), "127.0.0.1", true},
		{"a bad entry hides a picked key", proxied, req("127.0.0.1:1", "192.0.2.99, garbage"), "127.0.0.1", true},
		{"a loopback client that is no trusted proxy", proxied, req("127.0.0.1:1", "203.0.113.1", "127.0.0.5"), "127.0.0.5", true},
	}
	for _, c := range cases {
		key, limited := c.s.source(c.r)
		if key != c.key || limited != c.limited {
			t.Errorf("%s: got %q %v, want %q %v", c.name, key, limited, c.key, c.limited)
		}
	}
}

func TestEnvelopeAddressesAreChecked(t *testing.T) {
	secret := newTestSecret()
	now := time.Unix(1_800_000_000, 0)
	fr := &fakeRelay{}
	s := &Server{Secret: secret, Relay: fr, Log: quietLog(), Now: func() time.Time { return now }}
	tsv := strconv.FormatInt(now.Unix(), 10)
	try := func(from string) int {
		req := httptest.NewRequest("POST", "/inbound", strings.NewReader("x"))
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set("X-AliasZero-Timestamp", tsv)
		req.Header.Set("X-AliasZero-From", from)
		req.Header.Set("X-AliasZero-To", "support@example.com")
		req.Header.Set("X-AliasZero-Signature", Sign(secret, tsv, from, "support@example.com", []byte("x")))
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, req)
		return w.Code
	}
	for _, bad := range []string{strings.Repeat("a", MaxEnvelopeAddress) + "@example.com", "a\x00b@example.com", "a\x1bb@example.com", "a\x7f@example.com", "\xff@example.com"} {
		if c := try(bad); c != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", bad, c)
		}
	}
	if fr.calls != 0 {
		t.Fatalf("relay called %d times for bad addresses", fr.calls)
	}
	// The null sender of a bounce and a UTF-8 address are fine.
	for _, good := range []string{"", "jöran@exämple.example"} {
		if c := try(good); c != http.StatusOK {
			t.Errorf("%q: status %d, want 200", good, c)
		}
	}
}

func TestPublicRoutesAreLimitedPerSource(t *testing.T) {
	k := &fakeKeys{}
	s := wkdServer(k)
	h := s.Routes()
	get := func(path, remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for i := 0; i < PublicBurst; i++ {
		if w := get("/healthz", "198.51.100.7:1"); w.Code != 200 {
			t.Fatalf("health check %d: %d", i, w.Code)
		}
	}
	if w := get("/healthz", "198.51.100.7:1"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", w.Code)
	}
	for i := 0; i < 2*PublicBurst; i++ {
		if w := get("/healthz", "127.0.0.1:1"); w.Code != 200 {
			t.Fatalf("local health check %d: %d", i, w.Code)
		}
	}
	if w := get("/healthz", "198.51.100.8:1"); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("another source: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
}

// Trying names in the key directory is how a scanner would list addresses.
// Misses are limited much harder than hits.
func TestKeyDirectoryMissesAreLimited(t *testing.T) {
	s := wkdServer(&fakeKeys{})
	h := s.Routes()
	get := func(local, remote string) int {
		r := httptest.NewRequest("GET", "/.well-known/openpgpkey/hu/"+pgp.Hash(local)+"?l="+local, nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < MissBurst; i++ {
		if c := get(fmt.Sprint("guess", i), "198.51.100.7:1"); c != 404 {
			t.Fatalf("miss %d: %d", i, c)
		}
	}
	if c := get("guess-more", "198.51.100.7:1"); c != http.StatusTooManyRequests {
		t.Fatalf("over the miss limit: %d", c)
	}
	if c := get("support", "198.51.100.9:1"); c != 200 {
		t.Fatalf("a hit from another source: %d", c)
	}
	for i := 0; i < 30; i++ {
		if c := get("support", "198.51.100.10:1"); c != 200 {
			t.Fatalf("hit %d: %d", i, c)
		}
	}
}

func TestErrorRepliesAreNotCachedOrSniffed(t *testing.T) {
	s := &Server{Secret: newTestSecret(), Relay: &fakeRelay{}, Log: quietLog()}
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, httptest.NewRequest("POST", "/inbound", nil))
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Server") != "" {
		t.Fatalf("headers %v", w.Header())
	}
	if strings.Contains(w.Body.String(), "goroutine") || strings.Contains(w.Body.String(), ".go:") {
		t.Fatalf("body %q", w.Body.String())
	}
}

func TestTheHTTPServerHasEveryTimeoutAndAHeaderLimit(t *testing.T) {
	srv := NewHTTPServer("127.0.0.1:0", http.NotFoundHandler(), quietLog())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes != MaxHeaderBytes || srv.ErrorLog == nil {
		t.Fatalf("server %+v", srv)
	}
	s := &Server{Secret: newTestSecret(), Relay: &fakeRelay{}, Log: quietLog()}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv = NewHTTPServer("", s.Routes(), quietLog())
	go srv.Serve(ln)
	defer srv.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Big: %s\r\n\r\n", strings.Repeat("a", MaxHeaderBytes+8192))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(line, "431") {
		t.Fatalf("huge header answered %q, want 431", line)
	}
}

func TestAHugeHeaderBlockIsRefusedBeforeTheRelay(t *testing.T) {
	secret := newTestSecret()
	now := time.Unix(1_800_000_000, 0)
	fr := &fakeRelay{}
	s := &Server{Secret: secret, Relay: fr, Log: quietLog(), Now: func() time.Time { return now }}
	body := strings.Repeat("X-Junk: a\r\n", 200000) + "\r\nbody\r\n"
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, signedPost(secret, now, "127.0.0.1:1", body, true))
	if w.Code != http.StatusUnprocessableEntity || fr.calls != 0 || !strings.Contains(w.Body.String(), "header") {
		t.Fatalf("status %d, calls %d, body %s", w.Code, fr.calls, w.Body.String())
	}
}
