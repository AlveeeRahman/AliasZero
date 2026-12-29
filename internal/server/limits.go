package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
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
		Handler:           agedConns(h),
		ConnContext:       withConnInfo,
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

// A keep-alive connection is closed after MaxConnAge or MaxRequestsPerConn
// requests, whichever comes first, so a client that sends a request now
// and then can't hold a place for ever. The client opens a new one, as
// RFC 9112 section 9.6 lets a server close a persistent connection.
var (
	MaxConnAge         = 2 * time.Minute
	MaxRequestsPerConn = 1000
)

type connInfoKey struct{}

type connInfo struct {
	start time.Time
	n     atomic.Int64
}

func withConnInfo(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connInfoKey{}, &connInfo{start: time.Now()})
}

// agedConns asks net/http to close a connection after this answer once it
// is too old or has served too many requests. Every request's body also has
// BodyReadTime to arrive, on every route.
func agedConns(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ci, ok := r.Context().Value(connInfoKey{}).(*connInfo); ok {
			if n := ci.n.Add(1); n >= int64(MaxRequestsPerConn) || time.Since(ci.start) >= MaxConnAge {
				w.Header().Set("Connection", "close")
			}
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(BodyReadTime))
		var body *trackedBody
		if r.Body != nil && r.Body != http.NoBody {
			body = &trackedBody{ReadCloser: r.Body}
			r.Body = body
			// An answer that comes before the body was read, as for a
			// refused post, says Connection: close. net/http then sends the
			// whole answer and closes the connection instead of waiting for
			// the rest of the body, so the place is free at once and the
			// client still gets a complete answer.
			w = &closeIfUnread{ResponseWriter: w, body: body}
		}
		h.ServeHTTP(w, r)
		if body != nil && !body.eof {
			// net/http writes the whole answer first and then reads what
			// is left of a small body before it closes. Ending the read
			// time now makes that read stop at once.
			_ = rc.SetReadDeadline(time.Now())
		}
	})
}

// closeIfUnread adds Connection: close to an answer whose request body was
// not read to its end when the answer started.
type closeIfUnread struct {
	http.ResponseWriter
	body  *trackedBody
	wrote bool
}

func (c *closeIfUnread) mark() {
	if !c.wrote {
		c.wrote = true
		if !c.body.eof {
			c.ResponseWriter.Header().Set("Connection", "close")
		}
	}
}

func (c *closeIfUnread) WriteHeader(code int) {
	c.mark()
	c.ResponseWriter.WriteHeader(code)
}

func (c *closeIfUnread) Write(b []byte) (int, error) {
	c.mark()
	return c.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection's own writer.
func (c *closeIfUnread) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// trackedBody notes whether a request body was read to its end.
type trackedBody struct {
	io.ReadCloser
	eof bool
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.eof = true
	}
	return n, err
}

// MaxRequestsPerClient is how many requests one client may have under way
// at once. A trusted proxy brings every client over its own connections,
// which have no cap per source, so without this one client behind it that
// sends its bodies slowly could take every place, the proxy's reserve too.
// Past it the client is told to come back later and the connection is
// closed, so the place is free again at once.
const MaxRequestsPerClient = 32

// Clients behind a trusted proxy can be many, each with its own /64, so
// they are also held as a whole and by network, as connlimit.go holds
// direct clients:
//
//   - MaxProxiedRequests is the most requests all of them may have under
//     way at once, well below the places the listener keeps for the proxy
//     (MaxConns + localReserve), so the proxy's own requests, such as the
//     health check, and its idle connections always find one.
//   - perNetwork(MaxRequestsPerClient) is the most from one IPv4 /24 or
//     IPv6 /48.
//   - proxiedReserve more are kept for clients whose signed post passed in
//     the last verifiedFor: the Worker. A signature covers the body's hash,
//     so it can't be checked before the body is in, and anyone can send
//     the signature header. A client that has never sent a post that
//     verified can't use the reserve however many addresses it has. One
//     that shares the Worker's very address shares its limit, as before.
const (
	MaxProxiedRequests = MaxConns / 2
	proxiedReserve     = 64
	verifiedFor        = time.Hour
	maxVerified        = 1024 // clients remembered as verified
)

// slot is what one request under way holds of the limits for clients
// behind the proxy.
type slot int

const (
	noSlot slot = iota
	poolSlot
	reserveSlot
)

// proxiedReq is one request under way that holds a place of the pool for
// clients behind the proxy, under mu.
type proxiedReq struct {
	key, net string
	took     slot
	body     *bodyRead
	cut      func() // ends a body read still under way
}

// bodyRead notes when a request body has been read to its end or failed.
type bodyRead struct {
	io.ReadCloser
	done atomic.Bool
}

func (b *bodyRead) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.done.Store(true)
	}
	return n, err
}

// perClient holds a client of the limits to MaxRequestsPerClient requests
// under way, and clients behind a trusted proxy to the limits above. This
// host and a proxy that names no client are not held. A client behind the
// proxy that finds its network's places or the whole pool taken gets the
// place of the busiest client's oldest request, as the listener shares
// places among direct clients (connlimit.go), but only a request that is
// still sending its body is cut off: a post being handled is never
// stopped half way.
func (s *Server) perClient(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, addr, proxied, limited := s.client(r)
		if !limited {
			h.ServeHTTP(w, r)
			return
		}
		netKey := ""
		var me *proxiedReq
		if proxied {
			netKey = network(addr)
			me = &proxiedReq{key: key, net: netKey}
			if r.Body != nil && r.Body != http.NoBody {
				me.body = &bodyRead{ReadCloser: r.Body}
				r.Body = me.body
				rc := http.NewResponseController(w)
				me.cut = func() { _ = rc.SetReadDeadline(time.Unix(1, 0)) }
			}
		}
		signed := r.Method == http.MethodPost && r.URL.Path == "/inbound" && r.Header.Get("X-AliasZero-Signature") != ""
		s.mu.Lock()
		if s.inFlight == nil {
			s.inFlight = map[string]int{}
			s.proxiedNets = map[string]int{}
			s.proxiedReqs = map[string][]*proxiedReq{}
		}
		over := s.inFlight[key] >= MaxRequestsPerClient
		if !over && proxied {
			switch {
			case s.proxiedNets[netKey] < perNetwork(MaxRequestsPerClient) && s.proxiedPool < MaxProxiedRequests:
				s.addPooled(me)
			case signed && s.proxiedHeld < proxiedReserve && s.verifiedLocked(key):
				me.took = reserveSlot
				s.proxiedHeld++
			default:
				if v := s.proxiedVictim(me); v != nil {
					s.dropPooled(v)
					v.cut()
					s.addPooled(me)
				} else {
					over = true
				}
			}
		}
		if !over {
			s.inFlight[key]++
		}
		s.mu.Unlock()
		if over {
			refuseBusy(w)
			return
		}
		defer func() {
			s.mu.Lock()
			if s.inFlight[key]--; s.inFlight[key] <= 0 {
				delete(s.inFlight, key)
			}
			if me != nil {
				switch me.took {
				case poolSlot:
					s.dropPooled(me)
				case reserveSlot:
					s.proxiedHeld--
				}
			}
			s.mu.Unlock()
		}()
		h.ServeHTTP(w, r)
	})
}

// addPooled counts q in the pool and its network, under mu.
func (s *Server) addPooled(q *proxiedReq) {
	q.took = poolSlot
	s.proxiedPool++
	s.proxiedNets[q.net]++
	s.proxiedReqs[q.net] = append(s.proxiedReqs[q.net], q)
}

// dropPooled takes q out of the pool and its network, under mu.
func (s *Server) dropPooled(q *proxiedReq) {
	q.took = noSlot
	s.proxiedPool--
	if s.proxiedNets[q.net]--; s.proxiedNets[q.net] <= 0 {
		delete(s.proxiedNets, q.net)
	}
	qs := s.proxiedReqs[q.net]
	for i, x := range qs {
		if x == q {
			qs = append(qs[:i:i], qs[i+1:]...)
			break
		}
	}
	if len(qs) == 0 {
		delete(s.proxiedReqs, q.net)
	} else {
		s.proxiedReqs[q.net] = qs
	}
}

// proxiedVictim picks the request whose place q may take, under mu, or
// nil. When q's network is full it is the oldest request of the client
// there that holds at least two more than q's own client. When only the
// pool is full it is taken from the network that holds the most, when
// that one holds at least two more than q's, else from q's own network as
// above. Only a request still sending its body can be picked.
func (s *Server) proxiedVictim(q *proxiedReq) *proxiedReq {
	mine := s.proxiedReqs[q.net]
	have := 0
	for _, x := range mine {
		if x.key == q.key {
			have++
		}
	}
	if s.proxiedNets[q.net] < perNetwork(MaxRequestsPerClient) {
		big := ""
		for k, n := range s.proxiedNets {
			if big == "" || n > s.proxiedNets[big] {
				big = k
			}
		}
		if big != "" && big != q.net && s.proxiedNets[big] > len(mine)+1 {
			k, _ := busiestReq(s.proxiedReqs[big])
			return oldestCuttable(s.proxiedReqs[big], k)
		}
	}
	k, n := busiestReq(mine)
	if n <= have+1 {
		return nil
	}
	return oldestCuttable(mine, k)
}

// busiestReq is the client with the most requests in qs and how many. Of
// two with as many, it is the one whose oldest request is older.
func busiestReq(qs []*proxiedReq) (key string, n int) {
	count := make(map[string]int, len(qs))
	for _, q := range qs {
		count[q.key]++
	}
	for _, q := range qs {
		if count[q.key] > n {
			key, n = q.key, count[q.key]
		}
	}
	return key, n
}

// oldestCuttable is the oldest request of client key in qs whose body is
// still being sent, or nil.
func oldestCuttable(qs []*proxiedReq, key string) *proxiedReq {
	for _, q := range qs {
		if q.key == key && q.body != nil && q.cut != nil && !q.body.done.Load() {
			return q
		}
	}
	return nil
}

// verified notes that a post from r's client passed its signature check.
func (s *Server) verified(r *http.Request) {
	key, _, proxied, limited := s.client(r)
	if !limited || !proxied {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.verifiedAt == nil {
		s.verifiedAt = map[string]time.Time{}
	}
	if _, ok := s.verifiedAt[key]; !ok && len(s.verifiedAt) >= maxVerified {
		for k, at := range s.verifiedAt {
			if now.Sub(at) > verifiedFor {
				delete(s.verifiedAt, k)
			}
		}
		if len(s.verifiedAt) >= maxVerified {
			return
		}
	}
	s.verifiedAt[key] = now
}

// verifiedLocked reports whether key's signed post passed in the last
// verifiedFor, under mu.
func (s *Server) verifiedLocked(key string) bool {
	at, ok := s.verifiedAt[key]
	return ok && time.Since(at) <= verifiedFor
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
	key, _, _, limited := s.client(r)
	return key, limited
}

// client is source with the client's address, and whether a trusted proxy
// named it.
func (s *Server) client(r *http.Request) (key string, addr netip.Addr, proxied, limited bool) {
	a, ok := remoteAddr(r.RemoteAddr)
	if !ok {
		return "", netip.Addr{}, false, false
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
				return ratelimit.Key(proxy), proxy, true, true
			}
			if !s.trusted(p) {
				return ratelimit.Key(p), p, true, true
			}
		}
		// The proxy named no client but itself and other trusted proxies.
		return "", netip.Addr{}, false, false
	}
	if a.IsLoopback() {
		return "", netip.Addr{}, false, false
	}
	return ratelimit.Key(a), a, false, true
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

// refuseBusy answers 503 and closes the connection at once. The request's
// body is not read, so net/http would otherwise wait for it, and then wait
// again before closing (its RST avoidance), holding the place all along.
func refuseBusy(w http.ResponseWriter) {
	const msg = "{\"error\":\"busy\"}\n"
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		w.Header().Set("Connection", "close")
		w.Header().Set("Retry-After", "60")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(msg))
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = buf.WriteString("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 60\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(msg)) + "\r\n\r\n" + msg)
	_ = buf.Flush()
}
