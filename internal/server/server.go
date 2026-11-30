// Package server is the HTTP side: the inbound endpoint that the Cloudflare
// Email Worker (or any other inbound hook) posts raw mail to, and a health
// check.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// MaxMessage is the largest message accepted, the same 25 MiB limit as
// Cloudflare Email Routing.
const MaxMessage = 25 << 20

// MaxSkew is how far the signed timestamp may be from the server clock.
const MaxSkew = 5 * time.Minute

// Handler is the inbound hook.
type Handler interface {
	Handle(ctx context.Context, rcpt string, raw []byte) (relay.Result, error)
}

// Server serves /inbound and /healthz.
type Server struct {
	Secret []byte
	Relay  Handler
	Log    *slog.Logger
	Now    func() time.Time
}

// Sign is the signature the Worker sends: HMAC-SHA256 over the timestamp,
// the envelope sender and recipient and the SHA-256 of the body.
func Sign(secret []byte, ts, from, to string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, secret)
	io.WriteString(m, ts+"\n"+from+"\n"+to+"\n"+hex.EncodeToString(sum[:]))
	return hex.EncodeToString(m.Sum(nil))
}

// Routes returns the HTTP handler.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("POST /inbound", s.inbound)
	return mux
}

func (s *Server) reply(w http.ResponseWriter, code int, v map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) inbound(w http.ResponseWriter, r *http.Request) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	ts, from, to := r.Header.Get("X-AliasZero-Timestamp"), r.Header.Get("X-AliasZero-From"), r.Header.Get("X-AliasZero-To")
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || to == "" {
		s.reply(w, http.StatusBadRequest, map[string]string{"error": "missing headers"})
		return
	}
	if d := now().Sub(time.Unix(sec, 0)); d > MaxSkew || d < -MaxSkew {
		s.reply(w, http.StatusUnauthorized, map[string]string{"error": "stale request"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxMessage+1))
	if err != nil {
		s.reply(w, http.StatusRequestEntityTooLarge, map[string]string{"reject": "message too large"})
		return
	}
	want := Sign(s.Secret, ts, from, to, body)
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-AliasZero-Signature"))) {
		s.reply(w, http.StatusUnauthorized, map[string]string{"error": "bad signature"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := s.Relay.Handle(ctx, to, body)
	var rej relay.Rejected
	switch {
	case errors.As(err, &rej):
		s.reply(w, http.StatusUnprocessableEntity, map[string]string{"reject": rej.Reason})
	case err != nil:
		s.Log.Error("inbound failed", "to", to, "err", err)
		s.reply(w, http.StatusBadGateway, map[string]string{"error": "temporary failure"})
	default:
		s.reply(w, http.StatusOK, map[string]string{"status": string(res)})
	}
}
