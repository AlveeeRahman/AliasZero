package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeMetrics struct{ err error }

func (f fakeMetrics) WriteMetrics(_ context.Context, w io.Writer) error {
	if f.err != nil {
		return f.err
	}
	_, err := io.WriteString(w, "aliaszero_up 1\n")
	return err
}

func TestMetricsNeedTheToken(t *testing.T) {
	token := strings.Repeat("m", 32)
	mk := func(token string, m MetricsWriter) *Server {
		return &Server{Secret: []byte(strings.Repeat("s", 32)), Relay: &fakeRelay{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			MetricsToken: token, Metrics: m}
	}
	s := mk(token, fakeMetrics{})
	get := func(s *Server, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, req)
		return w
	}
	for _, auth := range []string{"", "Bearer wrong", token, "Basic " + token, "Bearer " + token + "x"} {
		if w := get(s, auth); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "aliaszero_up") {
			t.Fatalf("%q: %d %s", auth, w.Code, w.Body.String())
		}
	}
	w := get(s, "Bearer "+token)
	if w.Code != http.StatusOK || w.Body.String() != "aliaszero_up 1\n" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("good token: %d %q %q", w.Code, w.Body.String(), w.Header().Get("Content-Type"))
	}
	if w := get(mk(token, fakeMetrics{err: errors.New("database is locked")}), "Bearer "+token); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "locked") {
		t.Fatalf("store error: %d %s", w.Code, w.Body.String())
	}
	if w := get(mk("", fakeMetrics{}), "Bearer "+token); w.Code != http.StatusNotFound {
		t.Fatalf("off: %d", w.Code)
	}
}
