package line

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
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

	mu    sync.Mutex
	conns map[string]*quic.Conn
}

func (c *Client) tlsConfig(t Target) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       t.Domain,
		NextProtos:       []string{ALPN},
		Certificates:     []tls.Certificate{c.Identity.Cert},
		CurvePreferences: curves(c.RequirePQ),
		// The peer is trusted by its pinned key, checked below, not by a
		// certificate authority. The handshake's CertificateVerify proves
		// the peer holds that key.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			pin, err := pinOf(raw)
			if err != nil {
				return err
			}
			if pin != t.Pin {
				return fmt.Errorf("line: %s presented key %s, its pin is %s", t.Domain, pin, t.Pin)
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
	key := t.Addr + " " + t.Pin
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
	qc, err := quic.DialAddr(dctx, t.Addr, c.tlsConfig(t), c.quicConfig())
	if err != nil {
		return nil, &FallbackError{Reason: c.classify(err, ctx), Err: err}
	}
	st := qc.ConnectionState().TLS
	if c.RequirePQ && (st.Version != tls.VersionTLS13 || !PostQuantum(st.CurveID)) {
		qc.CloseWithError(0x10, "post-quantum key exchange required")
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
	case errors.As(err, &te):
		// TLS alert 40 (handshake_failure) is what a TLS 1.3 server sends
		// when no key exchange group is shared. With only hybrid groups
		// offered, that means the peer has no post-quantum key exchange.
		if c.RequirePQ && te.ErrorCode == quic.TransportErrorCode(0x100+40) {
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

// Deliver sends one message to t on a stream of its own. A *FallbackError
// means nothing was sent. A Reply is the peer's answer when it was not 2xx.
// Any other error means the message may or may not have arrived, so the
// caller must not send it another way: it should report a temporary failure
// and let the sending side retry, which the receiving relay turns into a
// duplicate it drops.
func (c *Client) Deliver(ctx context.Context, t Target, e Envelope) (Delivery, error) {
	start := time.Now()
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
			return Delivery{}, &FallbackError{Reason: ReasonHandshake, Err: err}
		}
	}
	if len(e.Raw) <= BulkSize {
		str.SetPriority(1, false)
	} else {
		str.SetPriority(5, true)
	}
	_ = str.SetWriteDeadline(time.Now().Add(transferDeadline(len(e.Raw))))
	if err := writeEnvelope(str, e); err != nil {
		str.CancelWrite(1)
		str.CancelRead(1)
		return Delivery{}, fmt.Errorf("line: sending to %s: %w", t.Domain, err)
	}
	if err := str.Close(); err != nil {
		return Delivery{}, fmt.Errorf("line: sending to %s: %w", t.Domain, err)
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
		return d, fmt.Errorf("line: %s: %w", t.Domain, err)
	}
	if rep.Code >= 300 {
		return d, rep
	}
	return d, nil
}

func (c *Client) drop(t Target, qc *quic.Conn) {
	key := t.Addr + " " + t.Pin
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
}
