package line

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

// Timing and size values. The reasons for each are in docs/V2-LINE.md.
const (
	// HandshakeIdleTimeout ends a connection attempt that hears nothing back.
	// RFC 9002 starts with a 333 ms RTT estimate, so the first Initial packet
	// is resent after about 1 s and the second after about 3 s. Three
	// seconds lets two Initial packets go unanswered before Line gives up.
	// quic-go also ends a handshake that takes twice this long.
	HandshakeIdleTimeout = 3 * time.Second
	// MaxIdleTimeout closes a connection with no traffic, so a peer that
	// stops answering cannot hold a connection open.
	MaxIdleTimeout = 60 * time.Second
	keepAlive      = 20 * time.Second
	// BulkSize splits small messages from large ones. Small ones are sent
	// first (RFC 9218 urgency 1), large ones share what is left (urgency 5).
	BulkSize = 256 << 10
	// MinRate is the slowest a message may move in either direction, after
	// a 30 s grace. A slower peer is cut off instead of holding buffers.
	MinRate   = 32 << 10
	rateGrace = 30 * time.Second
	// ReplyTimeout is how long the receiving server may take to hand a
	// message on. The HTTP inbound hook allows the relay 10 minutes.
	ReplyTimeout = 11 * time.Minute
)

// transferDeadline is the time n bytes may take at MinRate, plus the grace.
func transferDeadline(n int) time.Duration {
	return rateGrace + time.Duration(n)*time.Second/MinRate
}

// Fallback reasons. Only these let a message leave by SMTP instead of Line.
const (
	ReasonUDPTimeout     = "udp_timeout"     // no answer to the QUIC handshake
	ReasonUDPUnreachable = "udp_unreachable" // the network refused the UDP packets
	ReasonUDPCooldown    = "udp_cooldown"    // the peer timed out a moment ago, not tried again yet
	ReasonHandshake      = "handshake_failed"
	ReasonPQ             = "pq_not_met"
	ReasonDNS            = "dns_error" // the SRV lookup itself failed
)

// FallbackError means nothing was sent over Line, so the message may be sent
// another way without being delivered twice.
type FallbackError struct {
	Reason string
	Err    error
}

func (e *FallbackError) Error() string { return "line " + e.Reason + ": " + e.Err.Error() }
func (e *FallbackError) Unwrap() error { return e.Err }

// hybridGroups combine ML-KEM (FIPS 203) with a classical curve.
var hybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// curves returns the key exchanges to offer. With requirePQ only hybrid
// ones are offered, so a peer that knows none fails the handshake.
func curves(requirePQ bool) []tls.CurveID {
	if requirePQ {
		return slices.Clone(hybridGroups)
	}
	return append(slices.Clone(hybridGroups), tls.X25519, tls.CurveP256)
}

// PostQuantum reports whether a TLS key exchange was a hybrid one.
func PostQuantum(g tls.CurveID) bool { return slices.Contains(hybridGroups, g) }

// Target is one peer to deliver to.
type Target struct {
	Domain, Pin, Addr string
	// PQPin is the pin of the peer's ML-DSA-65 key, from its owner pipe
	// policy. Set, the client asks only for ALPN2 and checks this pin.
	PQPin string
}

// Delivery describes one message sent over Line.
type Delivery struct {
	Took        time.Duration
	Group       tls.CurveID
	PacketsSent uint64
	PacketsLost uint64
	RTT         time.Duration
}

// Client sends messages to Line peers. It keeps one QUIC connection per peer
// and opens a new stream on it for every message.
type Client struct {
	Identity  *Identity
	RequirePQ bool
	// HandshakeTimeout overrides HandshakeIdleTimeout (tests).
	HandshakeTimeout time.Duration

	// groups replaces the offered key exchange groups (tests only).
	groups []tls.CurveID

	mu    sync.Mutex
	conns map[string]*quic.Conn
	tr    *quic.Transport
}

// transport returns the one UDP socket all dials share. quic.DialAddr binds
// an IPv4-only socket, so a peer on IPv6 could not be reached through it.
// A socket on [::] takes both families on Linux. Where IPv6 is switched off
// it falls back to IPv4 only.
func (c *Client) transport() (*quic.Transport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tr != nil {
		return c.tr, nil
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		if pc, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero}); err != nil {
			return nil, err
		}
	}
	c.tr = &quic.Transport{Conn: pc}
	return c.tr, nil
}

func resolveUDP(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	pn, err := net.DefaultResolver.LookupPort(ctx, "udp", port)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(pn))), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	// IPv4 first: the shared socket may be IPv4 only, and every IPv6 host
	// that publishes an A record also takes IPv4.
	slices.SortStableFunc(ips, func(a, b netip.Addr) int {
		if a.Unmap().Is4() == b.Unmap().Is4() {
			return 0
		}
		if a.Unmap().Is4() {
			return -1
		}
		return 1
	})
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ips[0].Unmap(), uint16(pn))), nil
}

func (c *Client) tlsConfig(t Target) *tls.Config {
	groups := c.groups
	if groups == nil {
		groups = curves(c.RequirePQ)
	}
	proto, want := ALPN, t.Pin
	if t.PQPin != "" {
		proto, want = ALPN2, t.PQPin
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       t.Domain,
		NextProtos:       []string{proto},
		Certificates:     []tls.Certificate{c.Identity.Cert},
		CurvePreferences: groups,
		// The peer is trusted by its pinned key, checked below, not by a
		// certificate authority. The handshake's CertificateVerify proves
		// the peer holds that key.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			pin, err := pinOf(raw)
			if err != nil {
				return err
			}
			if pin != want {
				return fmt.Errorf("line: %s presented key %s, its pin is %s", t.Domain, pin, want)
			}
			return nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != proto {
				return fmt.Errorf("line: %s agreed to %q, not %q", t.Domain, cs.NegotiatedProtocol, proto)
			}
			return nil
		},
	}
}

func (c *Client) quicConfig() *quic.Config {
	hs := c.HandshakeTimeout
	if hs == 0 {
		hs = HandshakeIdleTimeout
	}
	return &quic.Config{
		HandshakeIdleTimeout:  hs,
		MaxIdleTimeout:        MaxIdleTimeout,
		KeepAlivePeriod:       keepAlive,
		MaxIncomingStreams:    -1, // only the client opens streams
		MaxIncomingUniStreams: -1,
	}
}

// conn returns the open connection to t, or dials a new one.
func (c *Client) conn(ctx context.Context, t Target) (*quic.Conn, error) {
	key := t.Addr + " " + t.Pin + " " + t.PQPin
	c.mu.Lock()
	if c.conns == nil {
		c.conns = map[string]*quic.Conn{}
	}
	if qc, ok := c.conns[key]; ok && qc.Context().Err() == nil {
		c.mu.Unlock()
		return qc, nil
	}
	c.mu.Unlock()

	hs := c.HandshakeTimeout
	if hs == 0 {
		hs = HandshakeIdleTimeout
	}
	dctx, cancel := context.WithTimeout(ctx, 2*hs)
	defer cancel()
	tr, err := c.transport()
	if err != nil {
		return nil, &FallbackError{Reason: ReasonUDPUnreachable, Err: err}
	}
	raddr, err := resolveUDP(dctx, t.Addr)
	if err != nil {
		return nil, &FallbackError{Reason: ReasonDNS, Err: err}
	}
	qc, err := tr.Dial(dctx, raddr, c.tlsConfig(t), c.quicConfig())
	if err != nil {
		return nil, &FallbackError{Reason: c.classify(err, ctx), Err: err}
	}
	st := qc.ConnectionState().TLS
	if c.RequirePQ && (st.Version != tls.VersionTLS13 || !PostQuantum(st.CurveID)) {
		qc.CloseWithError(codeNeedPQ, "post-quantum key exchange required")
		return nil, &FallbackError{Reason: ReasonPQ, Err: fmt.Errorf("peer agreed on %v", st.CurveID)}
	}
	c.mu.Lock()
	if old, ok := c.conns[key]; ok && old.Context().Err() == nil {
		c.mu.Unlock()
		qc.CloseWithError(0, "duplicate")
		return old, nil
	}
	c.conns[key] = qc
	c.mu.Unlock()
	return qc, nil
}

// classify turns a dial error into a fallback reason.
func (c *Client) classify(err error, parent context.Context) string {
	var idle *quic.IdleTimeoutError
	var hst *quic.HandshakeTimeoutError
	var te *quic.TransportError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return ReasonUDPUnreachable
	case errors.As(err, &idle), errors.As(err, &hst):
		return ReasonUDPTimeout
	case errors.As(err, &te) && !te.Remote && te.ErrorCode == quic.InternalError && unreachableText(te.ErrorMessage):
		// quic-go reports a failed UDP write as a local INTERNAL_ERROR
		// that keeps only the text of the socket error.
		return ReasonUDPUnreachable
	case errors.As(err, &te):
		// TLS alert 40 (handshake_failure) is what a TLS 1.3 server sends
		// when no key exchange group is shared. Both ends of Line fix the
		// TLS version, ALPN and key type, so the groups are the only thing
		// that can fail to match, and every Line build offers the hybrid
		// groups first. No shared group therefore means one side requires
		// post-quantum key exchange and the other cannot do it.
		if te.ErrorCode == quic.TransportErrorCode(0x100+40) {
			return ReasonPQ
		}
		return ReasonHandshake
	case errors.Is(err, context.DeadlineExceeded) && parent.Err() == nil:
		return ReasonUDPTimeout
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return ReasonUDPUnreachable
	}
	return ReasonHandshake
}

func unreachableText(s string) bool {
	for _, t := range []string{"network is unreachable", "no route to host", "connection refused",
		"host is unreachable", "non-IPv4 address", "address family not supported"} {
		if strings.Contains(s, t) {
			return true
		}
	}
	return false
}

// refused reports whether err is the peer closing the connection during or
// right after the handshake. The server closes with these codes only before
// it accepts any stream, and a TLS alert means the handshake never finished
// on its side. In TLS 1.3 the client finishes first, so a server that
// refuses the client's key or key exchange does it after Dial returned. In
// every one of these cases the server read nothing, so falling back cannot
// deliver the message twice.
func (c *Client) refused(err error) (string, bool) {
	var te *quic.TransportError
	var ae *quic.ApplicationError
	switch {
	case errors.As(err, &ae) && ae.Remote && ae.ErrorCode == codeNeedPQ:
		return ReasonPQ, true
	case errors.As(err, &ae) && ae.Remote && ae.ErrorCode == codeUnknownKey:
		return ReasonHandshake, true
	case errors.As(err, &te) && te.Remote && te.ErrorCode.IsCryptoError():
		if te.ErrorCode == quic.TransportErrorCode(0x100+40) {
			return ReasonPQ, true
		}
		return ReasonHandshake, true
	}
	return "", false
}

// Connection close codes the server sends before accepting streams.
const (
	codeNeedPQ     quic.ApplicationErrorCode = 0x10
	codeUnknownKey quic.ApplicationErrorCode = 0x11
)

// Deliver sends one message to t on a stream of its own. A *FallbackError
// means nothing was sent. A Reply is the peer's answer when it was not 2xx.
// Any other error means the message may or may not have arrived, so the
// caller must not send it another way: it should report a temporary failure
// and let the sending side retry, which the receiving relay turns into a
// duplicate it drops.
func (c *Client) Deliver(ctx context.Context, t Target, e Envelope) (Delivery, error) {
	start := time.Now()
	if len(e.Raw) > MaxMessage {
		return Delivery{}, Reply{Code: 552, Text: "message larger than 25 MiB"}
	}
	qc, err := c.conn(ctx, t)
	if err != nil {
		return Delivery{}, err
	}
	str, err := qc.OpenStreamSync(ctx)
	if err != nil {
		// The connection died between uses. Nothing was written yet, so
		// one fresh connection is tried.
		c.drop(t, qc)
		if qc, err = c.conn(ctx, t); err != nil {
			return Delivery{}, err
		}
		if str, err = qc.OpenStreamSync(ctx); err != nil {
			c.drop(t, qc)
			if r, ok := c.refused(err); ok {
				return Delivery{}, &FallbackError{Reason: r, Err: err}
			}
			return Delivery{}, &FallbackError{Reason: ReasonHandshake, Err: err}
		}
	}
	if len(e.Raw) <= BulkSize {
		str.SetPriority(1, false)
	} else {
		str.SetPriority(5, true)
	}
	_ = str.SetWriteDeadline(time.Now().Add(transferDeadline(len(e.Raw))))
	werr := writeEnvelope(str, e)
	if werr == nil {
		if afterWrite != nil {
			afterWrite(str)
		}
		// The server answers once it has read the whole message, and then
		// stops reading, which can reach this side before Close and make
		// Close fail. The message was handed over in full by then, so its
		// fate is the answer read below, not the Close error. Taking the
		// Close error as a failure turned an accepted message into a
		// retry, and the retry into a second copy for the customer.
		_ = str.Close()
	}
	if werr != nil {
		// The peer may have refused the message before reading all of it
		// (too large, busy, wrong sender domain). It then stops reading
		// and writes its answer, so the answer is read before giving up.
		str.CancelWrite(1)
		_ = str.SetReadDeadline(time.Now().Add(earlyReplyTime))
		rep, err := readReply(str)
		str.CancelRead(0)
		if err == nil && rep.Code >= 300 {
			return Delivery{}, replyError(rep)
		}
		if r, ok := c.refused(werr); ok {
			c.drop(t, qc)
			return Delivery{}, &FallbackError{Reason: r, Err: werr}
		}
		return Delivery{}, fmt.Errorf("line: sending to %s: %w", t.Domain, werr)
	}
	_ = str.SetReadDeadline(time.Now().Add(ReplyTimeout))
	rep, err := readReply(str)
	str.CancelRead(0)
	st := qc.ConnectionStats()
	d := Delivery{
		Took: time.Since(start), Group: qc.ConnectionState().TLS.CurveID,
		PacketsSent: st.PacketsSent, PacketsLost: st.PacketsLost, RTT: st.SmoothedRTT,
	}
	if err != nil {
		if r, ok := c.refused(err); ok {
			c.drop(t, qc)
			return Delivery{}, &FallbackError{Reason: r, Err: err}
		}
		return d, fmt.Errorf("line: %s: %w", t.Domain, err)
	}
	if rep.Code >= 300 {
		return d, replyError(rep)
	}
	return d, nil
}

// replyError is the error for a non-2xx answer. A peer that does not take
// this server's key for the sender's domain answers before its relay sees
// the message. That can be a passing DNS failure on its side, or a policy
// it has not fetched again since a key change. Nothing was delivered, so
// it is a fallback like a refused handshake, not a bounce that would lose
// the mail. The normal path still has its own checks (Guard, sealing).
func replyError(rep Reply) error {
	if rep.Code == 550 && rep.Text == keyNotPublished {
		return &FallbackError{Reason: ReasonHandshake, Err: rep}
	}
	return rep
}

// afterWrite, when set by a test, runs between writing a message and
// closing the stream, so a test can hold the client at that point.
var afterWrite func(*quic.Stream)

// earlyReplyTime is how long the client waits for an answer after the peer
// stopped reading a message part way.
const earlyReplyTime = 5 * time.Second

func (c *Client) drop(t Target, qc *quic.Conn) {
	key := t.Addr + " " + t.Pin + " " + t.PQPin
	c.mu.Lock()
	if c.conns[key] == qc {
		delete(c.conns, key)
	}
	c.mu.Unlock()
}

// Close closes every connection.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, qc := range c.conns {
		qc.CloseWithError(0, "closing")
		delete(c.conns, k)
	}
	if c.tr != nil {
		c.tr.Close()
		c.tr.Conn.Close()
		c.tr = nil
	}
}
