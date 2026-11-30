package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

type fakeRelay struct {
	err   error
	calls int
}

func (f *fakeRelay) Handle(context.Context, string, []byte) (relay.Result, error) {
	f.calls++
	return relay.Forwarded, f.err
}

func post(t *testing.T, s *Server, ts time.Time, sig func(ts, body string) string, body string) *http.Response {
	t.Helper()
	tsv := strconv.FormatInt(ts.Unix(), 10)
	req := httptest.NewRequest("POST", "/inbound", strings.NewReader(body))
	req.Header.Set("X-AliasZero-Timestamp", tsv)
	req.Header.Set("X-AliasZero-From", "jane@customer.example")
	req.Header.Set("X-AliasZero-To", "support@buildforpeople.dev")
	req.Header.Set("X-AliasZero-Signature", sig(tsv, body))
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, req)
	return w.Result()
}

func TestInboundChecksTheSignatureAndTheClock(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@buildforpeople.dev", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	cases := map[string]struct {
		ts     time.Time
		sig    func(ts, body string) string
		relay  error
		status int
		calls  int
	}{
		"signed and fresh": {now, good, nil, 200, 1},
		"wrong secret": {now, func(ts, b string) string {
			return Sign([]byte("x"), ts, "jane@customer.example", "support@buildforpeople.dev", []byte(b))
		}, nil, 401, 0},
		"ten minutes old":   {now.Add(-10 * time.Minute), good, nil, 401, 0},
		"relay refuses":     {now, good, relay.Rejected{Reason: "unknown recipient"}, 422, 1},
		"relay cannot send": {now, good, io.ErrUnexpectedEOF, 502, 1},
	}
	for name, c := range cases {
		fr := &fakeRelay{err: c.relay}
		s := &Server{Secret: secret, Relay: fr, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
		res := post(t, s, c.ts, c.sig, "From: a@b.example\r\n\r\nhi")
		if res.StatusCode != c.status || fr.calls != c.calls {
			t.Errorf("%s: status %d calls %d, want %d %d", name, res.StatusCode, fr.calls, c.status, c.calls)
		}
	}
}

// testdata/signature.json is shared with workers/inbound/worker.test.mjs, so
// the Go server and the JavaScript Worker are held to the same signature.
func TestSignatureVectorSharedWithTheWorker(t *testing.T) {
	raw, err := os.ReadFile("testdata/signature.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]string
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if got := Sign([]byte(v["secret"]), v["ts"], v["from"], v["to"], []byte(v["body"])); got != v["signature"] {
		t.Fatalf("signature %s, vector %s", got, v["signature"])
	}
}
