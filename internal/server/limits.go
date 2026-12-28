package server

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AlveeeRahman/AliasZero/internal/ratelimit"
)

// Limits per source address. A signed request is never refused by them: a
// well-formed /inbound post is always read and its signature checked, and
// only requests that fail count. The numbers are generous for people and
// mail apps and small for a scanner that tries hundreds of requests.
const (
	// FailBurst failed signatures or tokens are answered as usual, then one
	// more every 30 seconds. Past that a failure gets 429.
	FailBurst = 10
	failRate  = 1.0 / 30
	// PublicBurst requests to the public routes (key directory, pipe
	// policy, health check), then one a second.
	PublicBurst = 60
	publicRate  = 1.0
	// MissBurst key directory lookups for addresses the relay does not
	// serve, then one every 30 seconds, so the directory can't be used to
	// list addresses quickly.
	MissBurst = 20
	missRate  = 1.0 / 30
)

// MaxHeaderBytes bounds the request line and headers. The Worker sends well
// under 2 KB. net/http answers 431 above it (net/http Server.MaxHeaderBytes).
const MaxHeaderBytes = 64 << 10

// MaxEnvelopeAddress bounds X-AliasZero-From and X-AliasZero-To. RFC 5321
// section 4.5.3.1.3 limits a path to 256 octets. The Worker sends UTF-8 as
// one byte per character, so a little more is allowed.
const MaxEnvelopeAddress = 1024

// NewHTTPServer is the HTTP server for Routes with every timeout set, so a
// client that sends its headers or body slowly, or keeps a connection idle,
// is cut off (net/http Server docs: ReadHeaderTimeout, ReadTimeout,
// WriteTimeout, IdleTimeout, MaxHeaderBytes). Serve it on Listen, which caps
// the connections open at once. Errors net/http logs itself,
// such as a recovered panic, go to log and never to the client.
func NewHTTPServer(addr string, h http.Handler, log *slog.Logger) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    MaxHeaderBytes,
	}
	if log != nil {
		srv.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelWarn)
	}
	return srv
}

func (s *Server) initLimits() {
	s.limitOnce.Do(func() {
		now := s.Now
		s.fails = &ratelimit.Limiter{Rate: failRate, Burst: FailBurst, Now: now}
		s.publicLimit = &ratelimit.Limiter{Rate: publicRate, Burst: PublicBurst, Now: now}
		s.misses = &ratelimit.Limiter{Rate: missRate, Burst: MissBurst, Now: now}
	})
}

// source is the key the limits use for a request, and false when the
// request is not limited: it came from this host, or from a trusted proxy
// that named no other client. Behind a proxy on this host every request
// comes from 127.0.0.1, so the proxy must be listed in TrustedProxies for
// limits per client to apply. X-Forwarded-For is read only from a trusted
// proxy, from the right, and the first address that is not a trusted proxy
// is the client, so a client cannot pick its own key. That client is
// limited even when it is a loopback address. An entry that is not an
// address (with a port, as some proxies write it, is fine) ends the search
// before any client is found: everything to its left may be the client's
// own words, so the request is limited under the proxy's own key rather
// than not at all.
func (s *Server) source(r *http.Request) (string, bool) {
	a, ok := remoteAddr(r.RemoteAddr)
	if !ok {
		return "", false
	}
	if s.trusted(a) {
		proxy := a
		var list []string
		for _, v := range r.Header.Values("X-Forwarded-For") {
			list = append(list, strings.Split(v, ",")...)
		}
		for i := len(list) - 1; i >= 0; i-- {
			p, ok := remoteAddr(strings.TrimSpace(list[i]))
			if !ok || p.Zone() != "" {
				return ratelimit.Key(proxy), true
			}
			if !s.trusted(p) {
				return ratelimit.Key(p), true
			}
		}
		// The proxy named no client but itself and other trusted proxies.
		return "", false
	}
	if a.IsLoopback() {
		return "", false
	}
	return ratelimit.Key(a), true
}

func remoteAddr(v string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(v); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(v); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// failed answers a request whose signature or token was wrong, or that
// could not be checked. It answers code and v as usual until the source has
// used up its failures, then 429.
func (s *Server) failed(w http.ResponseWriter, r *http.Request, code int, v map[string]string) {
	s.initLimits()
	if key, limited := s.source(r); limited && !s.fails.Allow(key) {
		tooMany(w)
		return
	}
	s.reply(w, code, v)
}

func tooMany(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte("{\"error\":\"too many requests\"}\n"))
}

// public limits a route anyone may call.
func (s *Server) public(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.initLimits()
		if key, limited := s.source(r); limited && !s.publicLimit.Allow(key) {
			tooMany(w)
			return
		}
		h(w, r)
	}
}

// envelopeAddress reports whether a signed envelope address is one the
// relay may be handed: not too long, valid UTF-8, and free of control
// characters. Go's server already refuses CR and LF in a header, and this
// keeps every other control character out of logs and headers too.
func envelopeAddress(v string) bool {
	if len(v) > MaxEnvelopeAddress || !utf8.ValidString(v) {
		return false
	}
	for _, c := range v {
		if c < ' ' || c == 0x7f || (c >= 0x80 && c < 0xa0) {
			return false
		}
	}
	return true
}
