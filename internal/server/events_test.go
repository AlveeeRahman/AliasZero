package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/webhook"
)

type fakeEvents struct {
	ids []string
	evs []relay.DeliveryEvent
	err error
}

func (f *fakeEvents) HandleDeliveryEvent(_ context.Context, id string, ev relay.DeliveryEvent) error {
	f.ids = append(f.ids, id)
	f.evs = append(f.evs, ev)
	return f.err
}

func TestEventsRoute(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	key := webhook.Secret("0123456789abcdef0123456789abcdef")
	fe := &fakeEvents{}
	s := &Server{Secret: []byte(strings.Repeat("s", 32)), Relay: &fakeRelay{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now }, EventsKey: key, Events: fe}
	h := s.Routes()
	body := `{"type":"email.bounced","data":{"from":"support@example.com","to":["jane@customer.example"],"bounce":{"type":"Permanent"}}}`
	post := func(sig string) int {
		req := httptest.NewRequest(http.MethodPost, "/events", strings.NewReader(body))
		ts := strconv.FormatInt(now.Unix(), 10)
		req.Header.Set("svix-id", "msg_1")
		req.Header.Set("svix-timestamp", ts)
		req.Header.Set("svix-signature", sig)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	good := "v1," + webhook.Sign(key, "msg_1", strconv.FormatInt(now.Unix(), 10), []byte(body))

	if code := post("v1,AAAA"); code != http.StatusUnauthorized || len(fe.ids) != 0 {
		t.Fatalf("bad signature: %d, handled %d", code, len(fe.ids))
	}
	if code := post(good); code != http.StatusOK || len(fe.ids) != 1 || fe.ids[0] != "msg_1" || fe.evs[0].Kind != relay.EventBounced || !fe.evs[0].Permanent {
		t.Fatalf("good: %d %+v", code, fe.evs)
	}
	fe.err = errors.New("database is locked")
	if code := post(good); code != http.StatusInternalServerError {
		t.Fatalf("store error: %d, want 500 so the provider retries", code)
	}

	// Without a key the route does not exist.
	off := (&Server{Secret: s.Secret, Relay: &fakeRelay{}, Events: fe}).Routes()
	req := httptest.NewRequest(http.MethodPost, "/events", strings.NewReader(body))
	w := httptest.NewRecorder()
	off.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("events without a key: %d", w.Code)
	}
}
