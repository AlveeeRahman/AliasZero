package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

// newTestSecret returns a fresh random 32-character secret for each test run,
// so no fixed secret sits in the repo.
func newTestSecret() []byte {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return []byte(hex.EncodeToString(b))
}

type fakeRelay struct {
	err   error
	calls int
	from  string    // the envelope sender of the last call
	until time.Time // the deadline of the last call's context
}

func (f *fakeRelay) Handle(ctx context.Context, from, _ string, _ []byte) (relay.Result, error) {
	f.calls++
	f.from = from
	f.until, _ = ctx.Deadline()
	return relay.Forwarded, f.err
}

func post(t *testing.T, s *Server, ts time.Time, sig func(ts, body string) string, body string) *http.Response {
	t.Helper()
	tsv := strconv.FormatInt(ts.Unix(), 10)
	req := httptest.NewRequest("POST", "/inbound", strings.NewReader(body))
	req.Header.Set("X-AliasZero-Timestamp", tsv)
	req.Header.Set("X-AliasZero-From", "jane@customer.example")
	req.Header.Set("X-AliasZero-To", "support@example.com")
	req.Header.Set("X-AliasZero-Signature", sig(tsv, body))
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, req)
	return w.Result()
}

func TestInboundChecksTheSignatureAndTheClock(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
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
			return Sign([]byte("x"), ts, "jane@customer.example", "support@example.com", []byte(b))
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

func TestAReplayedSignedRequestIsHandledOnce(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	fr := &fakeRelay{}
	s := &Server{Secret: secret, Relay: fr, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	for i := 0; i < 3; i++ {
		res := post(t, s, now, good, "From: a@b.example\r\n\r\nhi")
		if res.StatusCode != 200 {
			t.Fatalf("try %d: status %d", i, res.StatusCode)
		}
	}
	if fr.calls != 1 {
		t.Fatalf("relay ran %d times for one signed request, want 1", fr.calls)
	}
}

func TestTheDailyLimitAsksTheWorkerToTryLater(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	s := &Server{Secret: secret, Relay: &fakeRelay{err: relay.ErrQuota}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	res := post(t, s, now, good, "From: a@b.example\r\n\r\nhi")
	if res.StatusCode != 503 || res.Header.Get("Retry-After") == "" {
		t.Fatalf("status %d retry-after %q, want 503 with Retry-After", res.StatusCode, res.Header.Get("Retry-After"))
	}
}

// One sender's hourly limit is temporary: 429 makes the Worker ask the
// sending server to try again later instead of bouncing the mail.
func TestTheHourlyLimitAsksTheWorkerToTryLater(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	s := &Server{Secret: secret, Relay: &fakeRelay{err: relay.ErrBusy}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	res := post(t, s, now, good, "From: a@b.example\r\n\r\nhi")
	if res.StatusCode != 429 {
		t.Fatalf("status %d, want 429", res.StatusCode)
	}
}

// A retry that arrives while the first copy is still being sent gets a
// temporary answer, so the Worker asks the sending server to try again.
func TestAMessageStillBeingHandledAsksForARetry(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	s := &Server{Secret: secret, Relay: &fakeRelay{err: relay.ErrInFlight}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	res := post(t, s, now, good, "From: a@b.example\r\n\r\nhi")
	if res.StatusCode != 503 || res.Header.Get("Retry-After") == "" {
		t.Fatalf("status %d, Retry-After %q, want 503 with Retry-After", res.StatusCode, res.Header.Get("Retry-After"))
	}
}

// The relay needs the envelope sender to tell bounces from customer mail.
func TestTheEnvelopeSenderReachesTheRelay(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	fr := &fakeRelay{}
	s := &Server{Secret: secret, Relay: fr, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	if res := post(t, s, now, good, "From: a@b.example\r\n\r\nhi"); res.StatusCode != 200 || fr.from != "jane@customer.example" {
		t.Fatalf("status %d, envelope sender %q", res.StatusCode, fr.from)
	}
}

// The relay gets more time than one SMTP step, so a slow provider answer
// after the end of DATA is not cut off by the request's timeout.
func TestTheRelayHasTimeForASlowSend(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Now()
	fr := &fakeRelay{}
	s := &Server{Secret: secret, Relay: fr, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	post(t, s, now, good, "From: a@b.example\r\n\r\nhi")
	if left := time.Until(fr.until); left < 6*time.Minute {
		t.Fatalf("the relay got %v for one message, want more than one SMTP step", left.Round(time.Second))
	}
}

func TestOversizeAndMalformedRequestsAreRefusedBeforeTheBodyIsRead(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	fr := &fakeRelay{}
	s := &Server{Secret: newTestSecret(), Relay: fr, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	tsv := strconv.FormatInt(now.Unix(), 10)

	req := httptest.NewRequest("POST", "/inbound", strings.NewReader("x"))
	req.ContentLength = MaxMessage + 1
	req.Header.Set("X-AliasZero-Timestamp", tsv)
	req.Header.Set("X-AliasZero-To", "support@example.com")
	req.Header.Set("X-AliasZero-Signature", strings.Repeat("a", 64))
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, req)
	if w.Code != 413 {
		t.Fatalf("oversize: status %d, want 413", w.Code)
	}

	req = httptest.NewRequest("POST", "/inbound", strings.NewReader("x"))
	req.Header.Set("X-AliasZero-Timestamp", tsv)
	req.Header.Set("X-AliasZero-To", "support@example.com")
	req.Header.Set("X-AliasZero-Signature", "short")
	w = httptest.NewRecorder()
	s.Routes().ServeHTTP(w, req)
	if w.Code != 401 || fr.calls != 0 {
		t.Fatalf("short signature: status %d calls %d", w.Code, fr.calls)
	}
}

// The sending service refusing the relay itself says nothing about the
// message, so the Worker must ask the sending server to try again later.
func TestASendingServiceRefusalAsksTheWorkerToTryLater(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	err := fmt.Errorf("forward: %w: smtp auth: 535", relay.ErrSendingService)
	s := &Server{Secret: secret, Relay: &fakeRelay{err: err}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	res := post(t, s, now, good, "From: a@b.example\r\n\r\nhi")
	if res.StatusCode != 503 || res.Header.Get("Retry-After") == "" {
		t.Fatalf("status %d, Retry-After %q, want 503 with Retry-After", res.StatusCode, res.Header.Get("Retry-After"))
	}
}

// A message the relay could not take for now may come again at once, signed
// in the same second. It must reach the relay then, and only one that was
// taken is a duplicate.
func TestARequestThatFailedForNowCanComeAgain(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	f := &fakeRelay{err: relay.ErrInFlight}
	s := &Server{Secret: secret, Relay: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	for i, want := range []struct{ status, calls int }{{503, 1}, {200, 2}, {200, 2}} {
		res := post(t, s, now, good, "From: a@b.example\r\n\r\nhi")
		if res.StatusCode != want.status || f.calls != want.calls {
			t.Fatalf("try %d: status %d after %d calls, want %d after %d", i+1, res.StatusCode, f.calls, want.status, want.calls)
		}
		f.err = nil
	}
}

// askAgain sends the same request again while the first is being handled.
type askAgain struct {
	fakeRelay
	again func() int
	inner int
}

func (a *askAgain) Handle(ctx context.Context, from, to string, raw []byte) (relay.Result, error) {
	a.inner = a.again()
	return a.fakeRelay.Handle(ctx, from, to, raw)
}

// The first of two equal requests may still fail, so the second is asked to
// come later and is not told the message was taken.
func TestARequestIsNoDuplicateBeforeTheFirstHasItsAnswer(t *testing.T) {
	secret := newTestSecret()
	good := func(ts, body string) string {
		return Sign(secret, ts, "jane@customer.example", "support@example.com", []byte(body))
	}
	now := time.Unix(1_800_000_000, 0)
	f := &askAgain{fakeRelay: fakeRelay{err: relay.ErrInFlight}}
	s := &Server{Secret: secret, Relay: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	f.again = func() int { return post(t, s, now, good, "From: a@b.example\r\n\r\nhi").StatusCode }
	if res := post(t, s, now, good, "From: a@b.example\r\n\r\nhi"); res.StatusCode != 503 || f.inner != 503 || f.calls != 1 {
		t.Fatalf("first %d, second %d, %d calls, want 503, 503 and 1", res.StatusCode, f.inner, f.calls)
	}
}
