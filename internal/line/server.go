package line

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/mail"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/idna"

	"github.com/AlveeeRahman/AliasZero/internal/ratelimit"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// Handler takes a message the way the HTTP inbound hook hands it to the
// relay. *relay.Relay implements it.
type Handler interface {
	Handle(ctx context.Context, from, rcpt string, raw []byte) (relay.Result, error)
}

// Server limits. The reasons for each are in docs/V2-LINE.md.
const (
	// MaxStreamsPerConn is how many messages one connection may have open
	// at once.
	MaxStreamsPerConn = 32
	// MaxBulkPerPeer is how many large messages one peer may have open at
	// once. A small message never waits for this limit.
	MaxBulkPerPeer = 4
	// BufferBudget is the memory all messages being received may hold
	// together. A message announces its size first and takes that much
	// from the budget before its body is read.
	BufferBudget = 8 * MaxMessage
	headerTime   = 30 * time.Second
	// RelayTime bounds how long the relay may take with one message, as
	// for the HTTP inbound hook.
	RelayTime = 10 * time.Minute
	// MaxConnsPerSource is how many connections one address (one /64 for
	// IPv6) may have open or in its handshake at once. A peer keeps one.
	MaxConnsPerSource = 16
	// HandshakeBurst new connections from one address are taken at once,
	// then one every two seconds. Past RetryBurst, then one a second, the
	// address must first prove it can receive packets (a QUIC Retry, RFC
	// 9000 section 8.1.2), so a spoofed address can't use up its limits.
	HandshakeBurst = 30
	handshakeRate  = 0.5
	RetryBurst     = 10
	retryRate      = 1.0
	// MaxRefusalsPerConn is how many messages one connection may have
	// refused (5xx) before it is closed. A peer that sends to an address
	// that does not exist now and then stays far below it, and a scanner
	// trying keys, domains or addresses has to start over with a new
	// handshake, which the limits above count.
	MaxRefusalsPerConn = 16
)

// codeTooManyRefused closes a connection that had MaxRefusalsPerConn
// messages refused.
const codeTooManyRefused quic.ApplicationErrorCode = 0x12

// Server receives mail from Line peers and clients and hands it to Handler.
type Server struct {
	Identity *Identity
	// Domain is this instance's mail domain, used in the
	// Authentication-Results header added to peer mail.
	Domain string
	// Peers maps a peer's pin to its mail domains. One install can serve
	// several domains with one key. A peer may only send mail whose
	// envelope sender is in one of its own domains.
	Peers map[string][]string
	// Clients maps a client's pin to its name. A client is trusted like the
	// inbound Worker.
	Clients map[string]string
	// Discover, when set, lets a key that is not in Peers or Clients
	// connect. Each message it sends is then taken only when Discover
	// says the key is the one published for the domain of the envelope
	// sender (the owner pipe, internal/pipe).
	Discover  func(ctx context.Context, domain, pin string) bool
	Handler   Handler
	RequirePQ bool
	Stats     *Stats
	Log       *slog.Logger

	// groups replaces the offered key exchange groups (tests only).
	groups []tls.CurveID

	mu    sync.Mutex
	held  int64
	bulk  map[string]int
	conns map[string]int // open connections per source, under mu

	limitOnce         sync.Once
	handshakes, retry *ratelimit.Limiter
}

func (s *Server) initLimits() {
	s.limitOnce.Do(func() {
		s.handshakes = &ratelimit.Limiter{Rate: handshakeRate, Burst: HandshakeBurst}
		s.retry = &ratelimit.Limiter{Rate: retryRate, Burst: RetryBurst}
	})
}

// sourceKey is the key the limits use for a remote address.
func sourceKey(a net.Addr) string {
	if u, ok := a.(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(u.IP); ok {
			return ratelimit.Key(ip)
		}
	}
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ratelimit.Key(ap.Addr())
	}
	return a.String()
}

// verifySource is quic-go's Transport.VerifySourceAddress: a source that
// connects often, or already holds many connections, must answer a Retry
// before its handshake counts.
func (s *Server) verifySource(a net.Addr) bool {
	s.initLimits()
	key := sourceKey(a)
	s.mu.Lock()
	n := s.conns[key]
	s.mu.Unlock()
	return n >= MaxConnsPerSource/2 || !s.retry.Allow(key)
}

// connContext is quic-go's Transport.ConnContext. It refuses a connection
// from a source over its limits and counts the connection until it ends,
// handshake failures included.
func (s *Server) connContext(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	s.initLimits()
	key := sourceKey(info.RemoteAddr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = map[string]int{}
	}
	if s.conns[key] >= MaxConnsPerSource {
		return nil, errors.New("line: too many connections from this address")
	}
	// An address that is not verified may be spoofed, so it is not charged
	// for handshakes: verifySource sends it a Retry once it is busy.
	if info.AddrVerified && !s.handshakes.Allow(key) {
		return nil, errors.New("line: too many new connections from this address")
	}
	s.conns[key]++
	context.AfterFunc(ctx, func() {
		s.mu.Lock()
		if s.conns[key]--; s.conns[key] <= 0 {
			delete(s.conns, key)
		}
		s.mu.Unlock()
	})
	return ctx, nil
}

// openConns is how many connections a source holds (tests).
func (s *Server) openConns(a net.Addr) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[sourceKey(a)]
}

// conn is one accepted connection, shared by its streams.
type conn struct {
	qc       *quic.Conn
	refusals atomic.Int32
}

// refusalGrace lets the answer that reached the limit reach the peer before
// the connection is closed.
const refusalGrace = time.Second

// refusal counts a refused message, after its answer was written, and
// closes the connection at MaxRefusalsPerConn.
func (c *conn) refusal() {
	if c.refusals.Add(1) == MaxRefusalsPerConn {
		time.AfterFunc(refusalGrace, func() {
			c.qc.CloseWithError(codeTooManyRefused, "too many refused messages")
		})
	}
}

type who struct {
	name    string
	domains []string // empty for a client
	pin     string   // set for a key found through Discover
}

func (s *Server) lookup(pin string) (who, bool) {
	if ds, ok := s.Peers[pin]; ok && len(ds) > 0 {
		return who{name: ds[0], domains: ds}, true
	}
	if n, ok := s.Clients[pin]; ok {
		return who{name: "client " + n}, true
	}
	return who{}, false
}

func (s *Server) tlsConfig() *tls.Config {
	groups := s.groups
	if groups == nil {
		groups = curves(s.RequirePQ)
	}
	base := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{ALPN},
		Certificates:     []tls.Certificate{s.Identity.Cert},
		CurvePreferences: groups,
		ClientAuth:       tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			pin, err := pinOf(raw)
			if err != nil {
				return err
			}
			if _, ok := s.lookup(pin); !ok && s.Discover == nil {
				return fmt.Errorf("line: key %s is not a configured peer or client", pin)
			}
			return nil
		},
	}
	if s.Identity.PQ == nil {
		return base
	}
	// A 2.1.0 client asks for ALPN2 and gets the ML-DSA-65 certificate. A
	// 2.0 client asks for ALPN and gets the Ed25519 one it has pinned.
	pq := base.Clone()
	pq.NextProtos = []string{ALPN2}
	pq.Certificates = []tls.Certificate{s.Identity.PQCert}
	base.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(h.SupportedProtos, ALPN2) {
			return pq, nil
		}
		return nil, nil
	}
	return base
}

func (s *Server) quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           HandshakeIdleTimeout,
		MaxIdleTimeout:                 MaxIdleTimeout,
		MaxIncomingStreams:             MaxStreamsPerConn,
		MaxIncomingUniStreams:          -1,
		InitialStreamReceiveWindow:     256 << 10,
		MaxStreamReceiveWindow:         2 << 20,
		InitialConnectionReceiveWindow: 512 << 10,
		MaxConnectionReceiveWindow:     8 << 20,
	}
}

// Serve accepts connections on pc until ctx ends.
func (s *Server) Serve(ctx context.Context, pc net.PacketConn) error {
	tr := &quic.Transport{Conn: pc, VerifySourceAddress: s.verifySource, ConnContext: s.connContext}
	defer tr.Close()
	ln, err := tr.Listen(s.tlsConfig(), s.quicConfig())
	if err != nil {
		return err
	}
	defer ln.Close()
	for {
		qc, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.serveConn(ctx, qc)
	}
}

// ListenAndServe listens on a UDP address.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer pc.Close()
	return s.Serve(ctx, pc)
}

func (s *Server) serveConn(ctx context.Context, qc *quic.Conn) {
	st := qc.ConnectionState().TLS
	if s.RequirePQ && !PostQuantum(st.CurveID) {
		qc.CloseWithError(codeNeedPQ, "post-quantum key exchange required")
		return
	}
	pin, err := pinOf(rawOf(st.PeerCertificates))
	if err != nil {
		qc.CloseWithError(codeUnknownKey, "no certificate")
		return
	}
	w, ok := s.lookup(pin)
	if !ok && s.Discover != nil {
		w, ok = who{name: "key " + pin, pin: pin}, true
	}
	if !ok {
		qc.CloseWithError(codeUnknownKey, "unknown key")
		return
	}
	c := &conn{qc: qc}
	for {
		str, err := qc.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.serveStream(ctx, w, c, str)
	}
}

func rawOf(certs []*x509.Certificate) [][]byte {
	out := make([][]byte, 0, len(certs))
	for _, c := range certs {
		out = append(out, c.Raw)
	}
	return out
}

func (s *Server) take(n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held+n > BufferBudget {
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

func (s *Server) takeBulk(peer string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bulk == nil {
		s.bulk = map[string]int{}
	}
	if s.bulk[peer] >= MaxBulkPerPeer {
		return false
	}
	s.bulk[peer]++
	return true
}

func (s *Server) giveBulk(peer string) {
	s.mu.Lock()
	s.bulk[peer]--
	s.mu.Unlock()
}

func (s *Server) serveStream(ctx context.Context, w who, c *conn, str *quic.Stream) {
	defer str.Close()
	answer := func(code int, text string) {
		_ = str.SetWriteDeadline(time.Now().Add(headerTime))
		_ = writeReply(str, code, text)
		str.CancelRead(0)
	}
	_ = str.SetReadDeadline(time.Now().Add(headerTime))
	from, rcpt, size, err := readHeader(str)
	if errors.Is(err, errTooLarge) {
		answer(552, "message larger than 25 MiB")
		return
	}
	if errors.Is(err, errBadAddress) {
		answer(553, "envelope address has spaces or control characters")
		c.refusal()
		return
	}
	if err != nil {
		str.CancelRead(2)
		str.CancelWrite(2)
		return
	}
	peerDomain := ""
	extra := "" // a second domain the published key proved for the From header
	for _, d := range w.domains {
		if alignedDomain(asciiDomain(domainOf(from)), asciiDomain(d)) {
			peerDomain = d
			break
		}
	}
	published := false
	if w.pin != "" {
		fd := domainOf(from)
		if fd == "" || !s.Discover(ctx, fd, w.pin) {
			s.Log.Warn("line: key is not the one published for the sender's domain", "key", w.pin, "from_domain", fd)
			answer(550, keyNotPublished)
			c.refusal()
			return
		}
		peerDomain, published = fd, true
	}
	if len(w.domains) > 0 && peerDomain == "" {
		s.Log.Warn("line: peer sent mail from another domain", "peer", w.name, "from_domain", domainOf(from))
		answer(550, "envelope sender is not in this peer's domain")
		c.refusal()
		return
	}
	if size > BulkSize {
		if !s.takeBulk(w.name) {
			answer(451, "too many large messages from this peer at once, try again later")
			return
		}
		defer s.giveBulk(w.name)
	}
	if !s.take(int64(size)) {
		answer(451, "busy, try again later")
		return
	}
	defer s.give(int64(size))
	_ = str.SetReadDeadline(time.Now().Add(transferDeadline(size)))
	raw := make([]byte, size)
	if _, err := io.ReadFull(str, raw); err != nil {
		s.Log.Warn("line: message did not arrive in time", "from", w.name, "size", size, "err", err)
		str.CancelRead(3)
		str.CancelWrite(3)
		return
	}
	// The From header a reader sees must be in a domain the peer proved,
	// as the envelope sender already is. The relay labels mail by the edge's
	// DMARC result, and mail from a peer has none, so without this a peer
	// could write any From (RFC 8601 section 7.1, and DMARC's alignment of
	// the From domain). Mail programs in ALIASZERO_LINE_CLIENTS hand in their
	// owner's own mail and are not checked here.
	if peerDomain != "" {
		hd, ok := headerFromDomain(raw)
		aligned := ok && slices.ContainsFunc(append(slices.Clone(w.domains), peerDomain), func(d string) bool { return alignedDomain(hd, asciiDomain(d)) })
		if ok && !aligned && published {
			aligned = s.Discover(ctx, hd, w.pin)
			extra = hd
		}
		if !aligned {
			s.Log.Warn("line: From header is not in the peer's domain", "peer", w.name, "from_domain", hd)
			answer(550, "From header is not in this peer's domain")
			c.refusal()
			return
		}
	}
	switch {
	case published:
		raw = append(publishedAuthResults(s.Domain, peerDomain), raw...)
	case peerDomain != "":
		raw = append(authResults(s.Domain, peerDomain), raw...)
	}
	s.Stats.Received(w.name)

	// The relay keeps going if the peer hangs up, as with the HTTP hook,
	// so a send that is under way finishes and is recorded.
	hctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), RelayTime)
	defer cancel()
	if peerDomain != "" {
		hctx = WithPeer(hctx, append(slices.Clone(w.domains), peerDomain, extra)...)
	}
	var res relay.Result
	if err = relay.CheckHeader(raw); err == nil {
		res, err = s.Handler.Handle(hctx, from, rcpt, raw)
	}
	var rej relay.Rejected
	switch {
	case err == nil:
		answer(250, string(res))
	case errors.As(err, &rej):
		answer(550, rej.Reason)
		c.refusal()
	default:
		s.Log.Warn("line: relay could not take the message now", "from", w.name, "err", err)
		answer(451, "try again later")
	}
}

// headerFromDomain is the lower-case domain of the message's one From
// address. A message with no From, more than one, or one that does not
// parse gives false.
func headerFromDomain(raw []byte) (string, bool) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(m.Header["From"]) != 1 {
		return "", false
	}
	list, err := mail.ParseAddressList(m.Header.Get("From"))
	if err != nil || len(list) != 1 {
		return "", false
	}
	d := asciiDomain(domainOf(list[0].Address))
	return d, d != ""
}

// asciiDomain is d in its ASCII (A-label) form, so a From with a UTF-8
// domain matches a peer domain written in punycode. A name that does not
// convert is kept as it is.
func asciiDomain(d string) string {
	if a, err := idna.Lookup.ToASCII(d); err == nil {
		return strings.ToLower(a)
	}
	return d
}

type peerKey struct{}

// WithPeer marks ctx as carrying mail that a Line peer handed over on a
// connection checked against its pinned or published key. domains are the
// domains that key proved. Empty names are left out.
func WithPeer(ctx context.Context, domains ...string) context.Context {
	var ds []string
	for _, d := range domains {
		if d != "" {
			ds = append(ds, d)
		}
	}
	return context.WithValue(ctx, peerKey{}, ds)
}

// PeersOf returns the domains WithPeer put in ctx. Only the Line server
// sets them, so they can't come from the mail itself.
func PeersOf(ctx context.Context) []string {
	ds, _ := ctx.Value(peerKey{}).([]string)
	return ds
}

// keyNotPublished is the answer to a message from a key found through
// Discover that the sender's domain does not publish, as far as this server
// can tell. The message was not handed to the relay, so the client takes it
// as a reason to use the normal path, not as a bounce. 2.0 sends the same
// text, so a newer client falls back against a 2.0 server too.
const keyNotPublished = "this Line key is not published for the sender's domain"

// authResults is the header put on top of mail from a peer. The relay reads
// only the topmost Authentication-Results header and trusts it only when the
// receiving server it names is Cloudflare. Mail from a peer did not pass
// Cloudflare, so this header, naming this instance, comes first and any
// Cloudflare header the sender wrote lower down is not believed. RFC 8601
// "none" says no message authentication method was run. The comment says
// the connection came from the pinned key of the named peer.
func authResults(ours, peer string) []byte {
	return fmt.Appendf(nil, "Authentication-Results: %s; none (AliasZero Line, pinned key of peer %s)\r\n", ours, peer)
}

// publishedAuthResults is authResults for a key found through Discover: the
// connection came from the key the named domain publishes.
func publishedAuthResults(ours, peer string) []byte {
	return fmt.Appendf(nil, "Authentication-Results: %s; none (AliasZero Line, published key of %s)\r\n", ours, peer)
}
