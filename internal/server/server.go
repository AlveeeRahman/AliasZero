// Package server is the HTTP side: the inbound endpoint that the Cloudflare
// Email Worker (or any other inbound hook) posts raw mail to, and a health
// check.
package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/ratelimit"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/webhook"
)

// MaxMessage is the largest message accepted, the same 25 MiB limit as
// Cloudflare Email Routing.
const MaxMessage = 25 << 20

// MaxSkew is how far the signed timestamp may be from the server clock.
const MaxSkew = 5 * time.Minute

// Handler is the inbound hook. from and rcpt are the envelope sender and
// recipient, both covered by the Worker's signature.
type Handler interface {
	Handle(ctx context.Context, from, rcpt string, raw []byte) (relay.Result, error)
}

// MetricsWriter writes the relay's counts in the Prometheus text format.
type MetricsWriter interface {
	WriteMetrics(ctx context.Context, w io.Writer) error
}

// UnverifiedBytes is how many bytes of request bodies may be held at once
// before their signature has been checked. The signature covers the body, so
// the body has to be read first. The budget counts the buffer memory each
// body really uses, so a connection that sends little holds a small buffer:
// slow posts cannot keep signed mail out, and only a real flood of data makes
// the server answer busy.
const UnverifiedBytes = 8 * MaxMessage

// BodyReadTime bounds how long one request body may take to arrive.
const BodyReadTime = 30 * time.Second

// RelayTime bounds how long the relay may take with one message. It is
// longer than any one SMTP step, and it does not end when the Worker hangs
// up: a send that is under way finishes and is recorded, so the Worker's
// retry is seen as a duplicate instead of being sent twice or cut off.
const RelayTime = 10 * time.Minute

// chunk is how much of a body is read, and taken from the budget, at a time.
const chunk = 32 << 10

var errBusy = errors.New("busy")

// maxSeen bounds the replay cache. Signatures older than the skew window
// are dropped, so this only fills under a flood of valid signed requests.
const maxSeen = 20000

// Server serves /inbound and /healthz.
type Server struct {
	Secret []byte
	Relay  Handler
	Log    *slog.Logger
	Now    func() time.Time
	// WKD, when set, serves the relay key under /.well-known/openpgpkey/.
	WKD *WKD
	// PipePolicies, when set, maps each mail domain to its owner pipe
	// policy file, served at GET /.well-known/aliaszero.txt to requests for
	// aliaszero.<domain>. A file is read again on each request so a key
	// rotation needs no restart (docs/V2-OWNER-PIPE.md).
	PipePolicies map[string]string
	// Webhook and Events, when both are set, serve POST /events/{service}:
	// one mail provider's delivery events (bounces, spam complaints,
	// suppressions), checked by Webhook and handed to Events (events.go).
	Webhook *webhook.Receiver
	Events  EventHandler
	// MetricsToken and Metrics, when both are set, serve GET /metrics to a
	// request with "Authorization: Bearer MetricsToken".
	MetricsToken string
	Metrics      MetricsWriter
	// TrustedProxies are the proxies, such as Caddy on this host, whose
	// X-Forwarded-For header names the client for the limits per source
	// (limits.go). Requests from this host or from a trusted proxy that
	// names no other client are not limited.
	TrustedProxies []netip.Prefix

	limitOnce                  sync.Once
	fails, publicLimit, misses *ratelimit.Limiter

	once  sync.Once
	mu    sync.Mutex
	seen  map[string]time.Time
	using map[string]bool // signatures of requests with no answer yet
	held  int64           // bytes of unverified bodies in memory, under mu
	// inFlight counts the requests under way by client, under mu. The
	// others count those of clients behind a trusted proxy (limits.go):
	// proxiedPool in all, proxiedNets by network, proxiedHeld in the
	// reserve, and verifiedAt is when a client's signed post last passed.
	// proxiedReqs holds the requests in the pool by network, oldest first.
	inFlight                 map[string]int
	proxiedNets              map[string]int
	proxiedReqs              map[string][]*proxiedReq
	proxiedPool, proxiedHeld int
	verifiedAt               map[string]time.Time
}

func (s *Server) init() {
	s.once.Do(func() {
		s.seen = make(map[string]time.Time)
		s.using = make(map[string]bool)
	})
}

func (s *Server) take(n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held+n > UnverifiedBytes {
		return false
	}
	s.held += n
	return true
}

func (s *Server) give(n int64) {
	s.mu.Lock()
	s.held -= n
	s.mu.Unlock()
}

// readBody reads at most MaxMessage bytes. It takes memory from the shared
// budget only when the buffer grows, so the budget holds what is really in
// memory. Charging a chunk for every Read let a sender that trickles one byte
// at a time hold far more of the budget than it sent. It returns the bytes
// taken, which the caller gives back when the request ends.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, int64, error) {
	return s.readLimited(w, r, MaxMessage)
}

// readLimited is readBody with a smaller limit than MaxMessage.
func (s *Server) readLimited(w http.ResponseWriter, r *http.Request, limit int) ([]byte, int64, error) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(BodyReadTime))
	body := http.MaxBytesReader(w, r.Body, int64(limit))
	var buf []byte
	var taken int64
	for {
		if cap(buf)-len(buf) < chunk {
			size := min(2*cap(buf)+chunk, limit+chunk)
			grow := int64(size - cap(buf))
			if !s.take(grow) {
				return nil, taken, errBusy
			}
			taken += grow
			grown := make([]byte, len(buf), size)
			copy(grown, buf)
			buf = grown
		}
		n, err := body.Read(buf[len(buf) : len(buf)+chunk])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, taken, nil
		}
		if err != nil {
			return nil, taken, err
		}
	}
}

// firstUse records a signature and reports whether it is new. A signed
// request can only be replayed inside the skew window, so remembering
// signatures for twice that window stops every replay. busy means the caller
// has to try later: the first request with this signature has no answer yet,
// or no more signatures can be remembered.
func (s *Server) firstUse(sig string, now time.Time) (fresh, busy bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.using[sig] {
		// The first one may still fail, so this is no duplicate yet.
		return false, true
	}
	if _, ok := s.seen[sig]; ok {
		return false, false
	}
	if len(s.seen) >= maxSeen {
		for k, t := range s.seen {
			if now.Sub(t) > 2*MaxSkew {
				delete(s.seen, k)
			}
		}
		if len(s.seen) >= maxSeen {
			return false, true
		}
	}
	s.seen[sig] = now
	s.using[sig] = true
	return true, false
}

// endUse ends the use firstUse began. One that settled nothing, since the
// message was neither taken nor refused for good, can come again.
func (s *Server) endUse(sig string, settled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.using, sig)
	if !settled {
		delete(s.seen, sig)
	}
}

// Sign is the signature the Worker sends: HMAC-SHA256 over the timestamp,
// the envelope sender and recipient and the SHA-256 of the body.
func Sign(secret []byte, ts, from, to string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, secret)
	io.WriteString(m, ts+"\n"+from+"\n"+to+"\n"+hex.EncodeToString(sum[:]))
	return hex.EncodeToString(m.Sum(nil))
}

// ResendHeader marks a request from aliaszero safe resend. Its value is a
// fresh random nonce, 32 lower-case hex characters, that SignResend covers.
// A resend of a safe copy sends the mail exactly as the first request did,
// so without it a resend in the same second as that request would have the
// same signature, and the replay check would answer it as a duplicate and
// send nothing. One mail still goes out at most once: the relay's own
// duplicate check knows a mail it delivered.
const ResendHeader = "X-AliasZero-Resend"

// SignResend is the signature of a resend: HMAC-SHA256 like Sign, over a
// first line that says it is a resend and its nonce, so it can never equal
// the Worker's signature of the same mail, and a mark added to or taken
// from a request breaks its signature.
func SignResend(secret []byte, ts, nonce, from, to string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, secret)
	io.WriteString(m, "aliaszero-resend "+nonce+"\n"+ts+"\n"+from+"\n"+to+"\n"+hex.EncodeToString(sum[:]))
	return hex.EncodeToString(m.Sum(nil))
}

// resendNonce reports whether v is a resend nonce: 32 lower-case hex.
func resendNonce(v string) bool {
	if len(v) != 32 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Routes returns the HTTP handler.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.public(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, "ok\n")
	}))
	mux.HandleFunc("POST /inbound", s.inbound)
	if s.WKD != nil {
		mux.HandleFunc("GET /.well-known/openpgpkey/", s.public(s.wkd))
	}
	if len(s.PipePolicies) > 0 {
		mux.HandleFunc("GET /.well-known/aliaszero.txt", s.public(s.pipePolicy))
	}
	if s.MetricsToken != "" && s.Metrics != nil {
		mux.HandleFunc("GET /metrics", s.metrics)
	}
	if s.Webhook != nil && s.Events != nil {
		mux.HandleFunc("POST /events/{service}", s.events)
	}
	return s.perClient(mux)
}

// pipePolicy serves the owner pipe's policy file. It is public: it holds
// only public keys, and other owners' servers fetch it.
//
// The file is picked by the request's host, aliaszero.<domain>. A request
// to any other host gets the file only when there is just one, so a check
// with curl against the server's own name works.
func (s *Server) pipePolicy(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	path, ok := s.PipePolicies[strings.TrimPrefix(strings.TrimSuffix(host, "."), "aliaszero.")]
	if !ok && len(s.PipePolicies) == 1 {
		for _, p := range s.PipePolicies {
			path = p
		}
		ok = true
	}
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		s.Log.Error("pipe policy", "err", redact.Err(err))
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b)
}

// metrics serves the counts. Counts say how busy the relay is, so they
// need the token like everything else that isn't public.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.MetricsToken)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="aliaszero"`)
		s.failed(w, r, http.StatusUnauthorized, map[string]string{"error": "bad token"})
		return
	}
	var b bytes.Buffer
	if err := s.Metrics.WriteMetrics(r.Context(), &b); err != nil {
		s.Log.Error("metrics", "err", redact.Err(err))
		s.reply(w, http.StatusInternalServerError, map[string]string{"error": "temporary failure"})
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b.Bytes())
}

var quotesBack = strings.NewReplacer("&#39;", "'", "&#34;", `"`)

func (s *Server) reply(w http.ResponseWriter, code int, v map[string]string) {
	// A reason can carry text from the mail, so <, > and & in it are
	// escaped as HTML as well as JSON: no browser can read the answer as a
	// page, whatever the client does with the Content-Type. Quotes are put
	// back, since JSON escapes them and reasons such as "can't" use them.
	safe := make(map[string]string, len(v))
	for k, x := range v {
		safe[k] = quotesBack.Replace(html.EscapeString(x))
	}
	v = safe
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) inbound(w http.ResponseWriter, r *http.Request) {
	s.init()
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	ts, from, to := r.Header.Get("X-AliasZero-Timestamp"), r.Header.Get("X-AliasZero-From"), r.Header.Get("X-AliasZero-To")
	// 1 to 20 ASCII digits, as every client checks it. strconv.ParseInt alone
	// would also take a sign.
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || to == "" || len(ts) > 20 || strings.TrimLeft(ts, "0123456789") != "" {
		s.failed(w, r, http.StatusBadRequest, map[string]string{"error": "missing headers"})
		return
	}
	if !envelopeAddress(from) || !envelopeAddress(to) {
		s.failed(w, r, http.StatusBadRequest, map[string]string{"error": "bad envelope address"})
		return
	}
	if d := now().Sub(time.Unix(sec, 0)); d > MaxSkew || d < -MaxSkew {
		s.failed(w, r, http.StatusUnauthorized, map[string]string{"error": "stale request"})
		return
	}
	got := r.Header.Get("X-AliasZero-Signature")
	nonce, resend := r.Header.Get(ResendHeader), len(r.Header.Values(ResendHeader)) > 0
	if resend && (len(r.Header.Values(ResendHeader)) != 1 || !resendNonce(nonce)) {
		s.failed(w, r, http.StatusBadRequest, map[string]string{"error": "missing headers"})
		return
	}
	if len(got) != 64 {
		s.failed(w, r, http.StatusUnauthorized, map[string]string{"error": "bad signature"})
		return
	}
	if r.ContentLength > MaxMessage {
		s.reply(w, http.StatusRequestEntityTooLarge, map[string]string{"reject": "message too large"})
		return
	}
	body, taken, err := s.readBody(w, r)
	defer s.give(taken)
	if errors.Is(err, errBusy) {
		w.Header().Set("Retry-After", "30")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
		return
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		s.reply(w, http.StatusRequestEntityTooLarge, map[string]string{"reject": "message too large"})
		return
	}
	if err != nil {
		// A slow link is not a bad message. The Worker refuses mail for good
		// only on 413 and 422, so a 503 makes it retry.
		w.Header().Set("Retry-After", "60")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "body not received in time"})
		return
	}
	want := Sign(s.Secret, ts, from, to, body)
	if resend {
		want = SignResend(s.Secret, ts, nonce, from, to, body)
	}
	if !hmac.Equal([]byte(want), []byte(got)) {
		s.failed(w, r, http.StatusUnauthorized, map[string]string{"error": "bad signature"})
		return
	}
	s.verified(r)
	fresh, busy := s.firstUse(got, now())
	if busy {
		w.Header().Set("Retry-After", "60")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
		return
	}
	if !fresh {
		// The same signed request again. The first one was already handled,
		// so answer as if it worked and do nothing.
		s.reply(w, http.StatusOK, map[string]string{"status": "duplicate"})
		return
	}
	settled := false
	defer func() { s.endUse(got, settled) }()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), RelayTime)
	defer cancel()
	var res relay.Result
	if err = relay.CheckHeader(body); err == nil {
		res, err = s.Relay.Handle(ctx, from, to, body)
	}
	var rej relay.Rejected
	// Any other error asks for the message again, so the same request may
	// come again. The relay knows a message it already took.
	settled = err == nil || errors.As(err, &rej)
	switch {
	case errors.As(err, &rej):
		s.reply(w, http.StatusUnprocessableEntity, map[string]string{"reject": rej.Reason})
	case errors.Is(err, relay.ErrQuota):
		w.Header().Set("Retry-After", "3600")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "sending limit reached"})
	case errors.Is(err, relay.ErrSendingService):
		// The service that sends the relay's mail refused the relay. The
		// message is fine, so the sender's server keeps it and retries.
		w.Header().Set("Retry-After", "1800")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "sending service unavailable"})
	case errors.Is(err, relay.ErrInFlight):
		// A retry that arrived while the first copy is still being sent.
		w.Header().Set("Retry-After", "60")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
	case errors.Is(err, relay.ErrBusy):
		// One sender's hourly limit: temporary, so the Worker asks the
		// sending server to try again later.
		w.Header().Set("Retry-After", "3600")
		s.reply(w, http.StatusTooManyRequests, map[string]string{"error": "too many messages from this sender"})
	case err != nil:
		s.Log.Error("inbound failed", "to", redact.Email(to), "err", redact.Err(err))
		s.reply(w, http.StatusBadGateway, map[string]string{"error": "temporary failure"})
	default:
		s.reply(w, http.StatusOK, map[string]string{"status": string(res)})
	}
}
