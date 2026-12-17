package line

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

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
)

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

	mu   sync.Mutex
	held int64
	bulk map[string]int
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
	return &tls.Config{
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
	ln, err := quic.Listen(pc, s.tlsConfig(), s.quicConfig())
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
	for {
		str, err := qc.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.serveStream(ctx, w, str)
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

func (s *Server) serveStream(ctx context.Context, w who, str *quic.Stream) {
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
	if err != nil {
		str.CancelRead(2)
		str.CancelWrite(2)
		return
	}
	peerDomain := ""
	for _, d := range w.domains {
		if alignedDomain(domainOf(from), d) {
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
			return
		}
		peerDomain, published = fd, true
	}
	if len(w.domains) > 0 && peerDomain == "" {
		s.Log.Warn("line: peer sent mail from another domain", "peer", w.name, "from_domain", domainOf(from))
		answer(550, "envelope sender is not in this peer's domain")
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
	res, err := s.Handler.Handle(hctx, from, rcpt, raw)
	var rej relay.Rejected
	switch {
	case err == nil:
		answer(250, string(res))
	case errors.As(err, &rej):
		answer(550, rej.Reason)
	default:
		s.Log.Warn("line: relay could not take the message now", "from", w.name, "err", err)
		answer(451, "try again later")
	}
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
