package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
	"github.com/AlveeeRahman/AliasZero/internal/webhook"
)

var eventsNow = time.Unix(1_800_000_000, 0)

type fakeEvents struct {
	mu     sync.Mutex
	ids    []string
	evs    []relay.DeliveryEvent
	err    error
	failAt int // the call number (from 1) that returns err; 0 is every call
}

func (f *fakeEvents) HandleDeliveryEvent(_ context.Context, id string, ev relay.DeliveryEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids = append(f.ids, id)
	f.evs = append(f.evs, ev)
	if f.err != nil && (f.failAt == 0 || f.failAt == len(f.ids)) {
		return f.err
	}
	return nil
}

func (f *fakeEvents) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.ids)
}

func webhookFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "webhook", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func eventsServer(t *testing.T, service, key string, h EventHandler) (*Server, string) {
	t.Helper()
	password := hex.EncodeToString(newTestSecret())
	wh, err := webhook.New(service, password, key, newTestTokens())
	if err != nil {
		t.Fatal(err)
	}
	wh.Now = func() time.Time { return eventsNow }
	return &Server{Secret: newTestSecret(), Relay: &fakeRelay{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return eventsNow }, Webhook: wh, Events: h}, password
}

// postEvent posts body to path with the given credentials and headers.
func postEvent(s *Server, path, user, password string, h http.Header, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	for k, v := range h {
		req.Header[k] = v
	}
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, req)
	return w
}

func resendHeaders(key webhook.Secret, id string, at time.Time, body []byte) http.Header {
	ts := strconv.FormatInt(at.Unix(), 10)
	h := http.Header{}
	h.Set("svix-id", id)
	h.Set("svix-timestamp", ts)
	h.Set("svix-signature", "v1,"+webhook.Sign(key, id, ts, body))
	return h
}

func newResendKey() (webhook.Secret, string) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k, "whsec_" + base64.StdEncoding.EncodeToString(k)
}

func TestEventsRouteIsOffByDefault(t *testing.T) {
	s := &Server{Secret: newTestSecret(), Relay: &fakeRelay{}, Events: &fakeEvents{}}
	for _, path := range []string{"/events", "/events/resend", "/events/postmark"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s with events off: %d", path, w.Code)
		}
	}
}

func TestEventsChecksCredentialsBeforeAnythingElse(t *testing.T) {
	fe := &fakeEvents{}
	s, password := eventsServer(t, webhook.Postmark, "", fe)
	body := webhookFixture(t, "postmark/bounce-hard.json")
	for name, c := range map[string][2]string{
		"none":           {"", ""},
		"wrong password": {webhook.User, password + "x"},
		"other user":     {"admin", password},
	} {
		w := postEvent(s, "/events/postmark", c[0], c[1], nil, body)
		if w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic ") {
			t.Errorf("%s: %d %q", name, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
	if w := postEvent(s, "/events/resend", webhook.User, password, nil, body); w.Code != http.StatusNotFound {
		t.Errorf("other service's path: %d", w.Code)
	}
	if w := postEvent(s, "/events/postmark", webhook.User, password, nil, []byte("{broken")); w.Code != http.StatusBadRequest {
		t.Errorf("malformed: %d", w.Code)
	}
	if fe.calls() != 0 {
		t.Fatalf("handler called %d times for refused requests", fe.calls())
	}
	w := postEvent(s, "/events/postmark", webhook.User, password, nil, body)
	if w.Code != http.StatusOK || fe.calls() != 1 || fe.ids[0] != "postmark:Bounce:692560173" || !fe.evs[0].Permanent {
		t.Fatalf("good: %d %v %+v", w.Code, fe.ids, fe.evs)
	}
}

func TestEventsRefuseBodiesOverTheLimit(t *testing.T) {
	fe := &fakeEvents{}
	s, password := eventsServer(t, webhook.Postmark, "", fe)
	big := append([]byte(`{"RecordType":"Bounce","Details":"`), bytes.Repeat([]byte("a"), webhook.MaxBody)...)
	big = append(big, `"}`...)
	if w := postEvent(s, "/events/postmark", webhook.User, password, nil, big); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("with Content-Length: %d", w.Code)
	}
	// Without a Content-Length the limit holds while reading.
	req := httptest.NewRequest(http.MethodPost, "/events/postmark", io.MultiReader(bytes.NewReader(big)))
	req.ContentLength = -1
	req.SetBasicAuth(webhook.User, password)
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked: %d", w.Code)
	}
	if fe.calls() != 0 {
		t.Fatal("handler called")
	}
}

func TestResendEventsThroughTheRoute(t *testing.T) {
	fe := &fakeEvents{}
	key, whsec := newResendKey()
	s, password := eventsServer(t, webhook.Resend, whsec, fe)
	body := webhookFixture(t, "resend/bounced.json")
	post := func(h http.Header, b []byte) int {
		return postEvent(s, "/events/resend", webhook.User, password, h, b).Code
	}
	other, _ := newResendKey()
	noHeaders := http.Header{}
	cases := map[string]struct {
		h    http.Header
		body []byte
		want int
	}{
		"forged":          {resendHeaders(other, "msg_1", eventsNow, body), body, http.StatusUnauthorized},
		"missing headers": {noHeaders, body, http.StatusUnauthorized},
		"stale":           {resendHeaders(key, "msg_1", eventsNow.Add(-6*time.Minute), body), body, http.StatusUnauthorized},
		"changed body":    {resendHeaders(key, "msg_1", eventsNow, body), webhookFixture(t, "resend/delivered.json"), http.StatusUnauthorized},
	}
	for name, c := range cases {
		if code := post(c.h, c.body); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	if fe.calls() != 0 {
		t.Fatal("handler called for a refused request")
	}
	if code := post(resendHeaders(key, "msg_1", eventsNow, body), body); code != http.StatusOK || fe.ids[0] != "resend:msg_1" || fe.evs[0].MessageID != "<111-222-333@example.com>" {
		t.Fatalf("good: %d %v %+v", code, fe.ids, fe.evs)
	}
	// An event type the relay ignores still gets 200, so Resend stops.
	opened := webhookFixture(t, "resend/opened.json")
	if code := post(resendHeaders(key, "msg_2", eventsNow, opened), opened); code != http.StatusOK {
		t.Fatalf("ignored type: %d", code)
	}
	fe.err = errors.New("database is locked")
	if code := post(resendHeaders(key, "msg_3", eventsNow, body), body); code != http.StatusInternalServerError {
		t.Fatalf("store error: %d, want 500 so the provider retries", code)
	}
}

func mailgunBody(t *testing.T, key, data []byte, token string, at time.Time) []byte {
	t.Helper()
	ts := strconv.FormatInt(at.Unix(), 10)
	b, err := json.Marshal(map[string]any{
		"signature":  map[string]string{"timestamp": ts, "token": token, "signature": webhook.MailgunSign(key, ts, token)},
		"event-data": json.RawMessage(data),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMailgunEventsThroughTheRoute(t *testing.T) {
	fe := &fakeEvents{}
	key := []byte(hex.EncodeToString(newTestSecret()))
	s, password := eventsServer(t, webhook.Mailgun, string(key), fe)
	post := func(b []byte) int { return postEvent(s, "/events/mailgun", webhook.User, password, nil, b).Code }
	data := webhookFixture(t, "mailgun/failed-permanent.json")
	token := strings.Repeat("k", 50)

	fe.err = errors.New("database is locked")
	if code := post(mailgunBody(t, key, data, token, eventsNow)); code != http.StatusInternalServerError {
		t.Fatalf("store error: %d", code)
	}
	// Mailgun retries with the same token, and that is taken.
	fe.err = nil
	if code := post(mailgunBody(t, key, data, token, eventsNow)); code != http.StatusOK {
		t.Fatalf("retry: %d", code)
	}
	// A third time is a replay: 406, so Mailgun does not try again.
	if code := post(mailgunBody(t, key, data, token, eventsNow)); code != http.StatusNotAcceptable || fe.calls() != 2 {
		t.Fatalf("replay: %d, %d calls", code, fe.calls())
	}
	if fe.ids[1] != "mailgun:2kFItcrLQuKTdp-Ia2Xr7w" || fe.evs[1].MessageID != "<20260212174255.58bbb7ce85a423e5@example.com>" || fe.evs[1].From != "Example Support <support@example.com>" {
		t.Fatalf("event: %v %+v", fe.ids, fe.evs[1])
	}
	if code := post(mailgunBody(t, []byte("another key, long enough"), data, strings.Repeat("m", 50), eventsNow)); code != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d", code)
	}
	if code := post(mailgunBody(t, key, data, strings.Repeat("n", 50), eventsNow.Add(-webhook.MailgunWindow-time.Minute))); code != http.StatusUnauthorized {
		t.Fatalf("stale: %d", code)
	}
	if code := post([]byte("{not json")); code != http.StatusNotAcceptable {
		t.Fatalf("malformed: %d, want 406", code)
	}
	if fe.calls() != 2 {
		t.Fatalf("%d calls", fe.calls())
	}
}

func TestSendGridBatchThroughTheRoute(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	fe := &fakeEvents{}
	s, password := eventsServer(t, webhook.SendGrid, base64.StdEncoding.EncodeToString(der), fe)
	body := webhookFixture(t, "sendgrid/batch.json")
	sign := func(b []byte, at time.Time) http.Header {
		ts := strconv.FormatInt(at.Unix(), 10)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, webhook.SendGridDigest(ts, b))
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		h.Set("X-Twilio-Email-Event-Webhook-Signature", base64.StdEncoding.EncodeToString(sig))
		h.Set("X-Twilio-Email-Event-Webhook-Timestamp", ts)
		return h
	}
	post := func(h http.Header, b []byte) int {
		return postEvent(s, "/events/sendgrid", webhook.User, password, h, b).Code
	}

	if code := post(sign(body, eventsNow.Add(-11*time.Minute)), body); code != http.StatusUnauthorized {
		t.Fatalf("stale: %d", code)
	}
	if code := post(sign(body, eventsNow), append([]byte(" "), body...)); code != http.StatusUnauthorized {
		t.Fatalf("body changed after signing: %d", code)
	}
	// A failure part way through asks for the whole batch again.
	fe.err, fe.failAt = errors.New("database is locked"), 3
	if code := post(sign(body, eventsNow), body); code != http.StatusInternalServerError || fe.calls() != 3 {
		t.Fatalf("failure in a batch: %d, %d calls", code, fe.calls())
	}
	fe.err = nil
	fe.ids, fe.evs = nil, nil
	if code := post(sign(body, eventsNow), body); code != http.StatusOK || fe.calls() != 8 {
		t.Fatalf("batch: %d, %d calls", code, fe.calls())
	}
	addrs := map[string]bool{}
	for i, ev := range fe.evs {
		if !strings.HasPrefix(fe.ids[i], "sendgrid:") || ev.From != "" {
			t.Errorf("event %d: %q %+v", i, fe.ids[i], ev)
		}
		for _, a := range ev.To {
			addrs[a] = true
		}
	}
	if len(addrs) != 5 {
		t.Errorf("recipients: %v", addrs)
	}
	// Signed by SendGrid but not an array: taken, since SendGrid would
	// send the same body again for a long time.
	if code := post(sign([]byte("{}"), eventsNow), []byte("{}")); code != http.StatusOK {
		t.Fatalf("not an array: %d", code)
	}
}

// eventSender records the notes a real relay sends.
type eventSender struct {
	mu  sync.Mutex
	out []string
}

func (s *eventSender) Send(_ context.Context, _, rcpt string, _ []byte) error {
	s.mu.Lock()
	s.out = append(s.out, rcpt)
	s.mu.Unlock()
	return nil
}

// Through a real relay and store: a permanent bounce stops the address,
// the same event sent again changes nothing, and a delivered event that
// arrives after the bounce does not undo the stop.
func TestEventsEndToEndThroughARealRelay(t *testing.T) {
	key, err := seal.ParseKey(seal.NewKeyHex())
	if err != nil {
		t.Fatal(err)
	}
	sl, err := seal.New(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "r.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	alias, _ := mail.ParseAddress("Example Support <support@example.com>")
	snd := &eventSender{}
	rl := relay.New(relay.Config{
		Domain: "example.com", Aliases: []*mail.Address{alias},
		Owners: []string{"owner@gmail.example"}, ForwardTo: "owner@gmail.example", ReplyPrefix: "reply+",
	}, st, snd, slog.New(slog.NewTextHandler(io.Discard, nil)))

	rkey, whsec := newResendKey()
	s, password := eventsServer(t, webhook.Resend, whsec, rl)
	post := func(id, file string) int {
		body := webhookFixture(t, file)
		return postEvent(s, "/events/resend", webhook.User, password, resendHeaders(rkey, id, eventsNow, body), body).Code
	}
	ctx := context.Background()

	if code := post("msg_d0", "resend/bounced-temporary.json"); code != http.StatusOK {
		t.Fatalf("temporary bounce: %d", code)
	}
	if _, err := st.Suppressed(ctx, "jane@customer.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a temporary bounce stopped the address: %v", err)
	}
	if code := post("msg_b1", "resend/bounced.json"); code != http.StatusOK {
		t.Fatalf("bounce: %d", code)
	}
	sup, err := st.Suppressed(ctx, "jane@customer.example")
	if err != nil || sup.Reason != store.SuppressBounced {
		t.Fatalf("not stopped: %+v %v", sup, err)
	}
	notes := len(snd.out)
	if notes != 1 || snd.out[0] != "owner@gmail.example" {
		t.Fatalf("owner notes: %v", snd.out)
	}
	// The same event again, as a provider retry: handled once.
	if code := post("msg_b1", "resend/bounced.json"); code != http.StatusOK || len(snd.out) != notes {
		t.Fatalf("retry: %d, notes %v", code, snd.out)
	}
	// Delivered after bounced, out of order, does not undo the stop.
	if code := post("msg_v1", "resend/delivered.json"); code != http.StatusOK {
		t.Fatalf("delivered: %d", code)
	}
	if sup, err := st.Suppressed(ctx, "jane@customer.example"); err != nil || sup.Reason != store.SuppressBounced {
		t.Fatalf("stop undone: %+v %v", sup, err)
	}
}
