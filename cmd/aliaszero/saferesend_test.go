package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
	"github.com/AlveeeRahman/AliasZero/internal/server"
)

type countRelay struct {
	mu    sync.Mutex
	calls int
	res   relay.Result
	err   error
}

func (c *countRelay) Handle(context.Context, string, string, []byte) (relay.Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return c.res, c.err
}

// A resend in the same second as an earlier request for the same mail, the
// Worker's or an earlier resend, reaches the relay. The replay check still
// answers a copy of one signed request as a duplicate, and the relay's own
// duplicate check keeps one mail from going out twice.
func TestASafeResendInTheSameSecondReachesTheRelay(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	c := safecopy.Copy{ID: "0123456789abcdef", Kind: safecopy.KindForward, Stage: safecopy.StageReceived,
		EnvFrom: "jane@customer.example", Rcpt: "support@example.com", Raw: []byte("From: jane@customer.example\r\nMessage-ID: <r1@customer.example>\r\n\r\nhi\r\n")}
	for try := 0; ; try++ {
		rl := &countRelay{err: relay.Rejected{Reason: "the mail provider refused the message: 550"}}
		srv := &server.Server{Secret: secret, Relay: rl, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		ts := httptest.NewServer(srv.Routes())
		start := time.Now().Unix()
		// The Worker's post of the mail, refused for good.
		tsv := strconv.FormatInt(start, 10)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/inbound", bytes.NewReader(c.Raw))
		req.Header.Set("X-AliasZero-Timestamp", tsv)
		req.Header.Set("X-AliasZero-From", c.EnvFrom)
		req.Header.Set("X-AliasZero-To", c.Rcpt)
		req.Header.Set("X-AliasZero-Signature", server.Sign(secret, tsv, c.EnvFrom, c.Rcpt, c.Raw))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		rl.res, rl.err = relay.Forwarded, nil
		cfg := config.Config{Secret: string(secret), Listen: strings.TrimPrefix(ts.URL, "http://")}
		var out bytes.Buffer
		sent, err := safeResendInbound(context.Background(), cfg, c, &out)
		second := time.Now().Unix() == start
		ts.Close()
		if !second && try < 5 {
			continue // the second changed between the two posts, try again
		}
		if err != nil || !sent || rl.calls != 2 {
			t.Fatalf("resend: sent %v, %d relay calls, %v: %s", sent, rl.calls, err, out.String())
		}
		return
	}
}

// The resend's own mark is signed: a Worker's signature with the mark added,
// or a resend's signature with the mark taken away, is refused.
func TestTheResendMarkIsSigned(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	rl := &countRelay{res: relay.Forwarded}
	srv := &server.Server{Secret: secret, Relay: rl, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	body := []byte("From: jane@customer.example\r\n\r\nhi\r\n")
	nonce := strings.Repeat("ab", 16)
	for name, c := range map[string]struct{ mark, sig string }{
		"mark added":   {nonce, ""},
		"mark changed": {strings.Repeat("cd", 16), "resend"},
		"mark removed": {"", "resend"},
		"bad mark":     {"zz", "resend"},
	} {
		tsv := strconv.FormatInt(time.Now().Unix(), 10)
		sig := server.Sign(secret, tsv, "jane@customer.example", "support@example.com", body)
		if c.sig == "resend" {
			sig = server.SignResend(secret, tsv, nonce, "jane@customer.example", "support@example.com", body)
		}
		req := httptest.NewRequest(http.MethodPost, "/inbound", bytes.NewReader(body))
		req.Header.Set("X-AliasZero-Timestamp", tsv)
		req.Header.Set("X-AliasZero-From", "jane@customer.example")
		req.Header.Set("X-AliasZero-To", "support@example.com")
		req.Header.Set("X-AliasZero-Signature", sig)
		if c.mark != "" {
			req.Header.Set(server.ResendHeader, c.mark)
		}
		w := httptest.NewRecorder()
		srv.Routes().ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if rl.calls != 0 {
		t.Fatalf("%d relay calls", rl.calls)
	}
}
