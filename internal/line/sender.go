package line

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// Cooldown is how long a peer whose UDP timed out goes straight to SMTP
// before Line is tried again, so each message does not wait out another
// handshake timeout. RFC 8305 (Happy Eyeballs) also keeps what it learns
// about a failing path for a while instead of paying for it on every try.
const Cooldown = 5 * time.Minute

// Sender sends a message over Line when the recipient's domain is a Line
// peer that advertises a listener, and otherwise hands it to Fallback, the
// normal SMTP path. It implements relay.Sender.
//
// Line is used only for configured peers, and, when Discover is set, for
// domains whose Line key Discover finds published (the owner pipe,
// internal/pipe). Mail to anyone else (Gmail, Outlook, any other domain)
// goes to SMTP, and that is counted as "not a Line peer", not as a
// fallback. Without Discover no DNS query is made for it.
//
// For a configured peer, the SMTP path is taken only when nothing was sent
// over Line: UDP blocked or timing out, a failed QUIC or TLS handshake, no
// post-quantum key exchange, or a failed SRV lookup. Each one is logged with
// its reason and counted. With Require on, none of them falls back: the
// message fails as temporary and the sending side tries again later.
//
// A fallback never sends with weaker protection than mail that never tried
// Line: it uses the same SMTP path, with its own TLS and post-quantum rules.
type Sender struct {
	Client *Client
	Peers  map[string]Peer
	// Discover, when set, is asked about a domain that is not in Peers.
	// It returns the domain's published Line pin as a Peer with no Addr,
	// and false when the domain publishes none.
	Discover  func(ctx context.Context, domain string) (Peer, bool)
	Discovery *Discovery
	Fallback  relay.Sender
	Require   bool
	// Guard, when set, decides whether a prefer-mode fallback may leave by
	// SMTP. It returns how the peer's domain makes senders use TLS
	// ("MTA-STS enforce", "DANE"), or an error when it does not, and the
	// message then waits and is tried again instead of going out over a
	// weaker path. Nil allows every fallback (ALIASZERO_LINE_FALLBACK=any).
	Guard func(ctx context.Context, domain string) (string, error)
	Stats *Stats
	Log   *slog.Logger
	Now   func() time.Time

	mu       sync.Mutex
	cooldown map[string]time.Time
}

func (s *Sender) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ErrLineRequired is returned instead of falling back when Require is on.
var ErrLineRequired = errors.New("Line is required for this peer (ALIASZERO_LINE=require) and could not be used, try again later")

// ErrUnprotectedFallback is returned instead of falling back when Guard
// finds that SMTP to the peer's domain can be pushed down to plain text.
var ErrUnprotectedFallback = errors.New("Line could not be used and SMTP to this peer is not protected by MTA-STS enforce or DANE (ALIASZERO_LINE_FALLBACK=protected), try again later")

// Send implements relay.Sender.
func (s *Sender) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	domain := domainOf(rcpt)
	peer, ok := s.Peers[domain]
	if !ok && s.Discover != nil {
		peer, ok = s.Discover(ctx, domain)
	}
	if !ok {
		s.Stats.NotLinePeer()
		return s.Fallback.Send(ctx, from, rcpt, raw)
	}
	addr := peer.Addr
	if addr == "" {
		var err error
		addr, err = s.Discovery.Lookup(ctx, domain)
		switch {
		case errors.Is(err, ErrNotAdvertised):
			s.Stats.NotAdvertised(domain)
			s.Log.Info("line: peer publishes no Line record, sending by SMTP", "peer", domain)
			return s.Fallback.Send(ctx, from, rcpt, raw)
		case err != nil:
			return s.fallback(ctx, domain, &FallbackError{Reason: ReasonDNS, Err: err}, from, rcpt, raw)
		}
	}
	if until, cooling := s.cooling(addr); cooling {
		return s.fallback(ctx, domain, &FallbackError{Reason: ReasonUDPCooldown,
			Err: fmt.Errorf("UDP to %s timed out, Line is tried again after %s", addr, until.Format(time.RFC3339))}, from, rcpt, raw)
	}
	// The relay's private result field is for our own SMTP sender only.
	_, lineRaw := authctx.Take(raw)
	d, err := s.Client.Deliver(ctx, Target{Domain: domain, Pin: peer.Pin, PQPin: peer.PQPin, Addr: addr}, Envelope{From: from, Rcpt: rcpt, Raw: lineRaw})
	var fe *FallbackError
	var rep Reply
	switch {
	case err == nil:
		s.Stats.Delivered(domain, d)
		s.Log.Debug("line: delivered", "peer", domain, "ms", d.Took.Milliseconds(), "key_exchange", d.Group.String(),
			"rtt_ms", d.RTT.Milliseconds(), "packets_sent", d.PacketsSent, "packets_lost", d.PacketsLost)
		if d.PacketsSent >= 100 && d.PacketsLost*20 > d.PacketsSent {
			s.Log.Warn("line: more than 5% of packets to this peer were lost", "peer", domain,
				"packets_sent", d.PacketsSent, "packets_lost", d.PacketsLost)
		}
		return nil
	case errors.As(err, &fe):
		if fe.Reason == ReasonUDPTimeout || fe.Reason == ReasonUDPUnreachable {
			s.setCooling(addr)
		}
		return s.fallback(ctx, domain, fe, from, rcpt, raw)
	case errors.As(err, &rep):
		s.Stats.Failed(domain)
		if rep.Temporary() {
			return fmt.Errorf("line: %w", rep)
		}
		return relay.Rejected{Reason: fmt.Sprintf("%s refused the message over Line: %d %s", domain, rep.Code, rep.Text)}
	default:
		// The message may have arrived. Sending it by SMTP too could
		// deliver it twice, so the send fails as temporary instead.
		s.Stats.Failed(domain)
		s.Log.Warn("line: send interrupted after the message was handed over, not falling back", "peer", domain, "err", err)
		return err
	}
}

func (s *Sender) fallback(ctx context.Context, domain string, fe *FallbackError, from, rcpt string, raw []byte) error {
	if s.Require {
		s.Stats.Failed(domain)
		s.Log.Warn("line: could not use Line and Line is required, not falling back", "peer", domain, "reason", fe.Reason, "err", fe.Err)
		return fmt.Errorf("%w: %v", ErrLineRequired, fe)
	}
	how := "not checked (ALIASZERO_LINE_FALLBACK=any)"
	if s.Guard != nil {
		var err error
		if how, err = s.Guard(ctx, domain); err != nil {
			s.Stats.Failed(domain)
			s.Log.Warn("line: could not use Line, and SMTP to this peer is not protected, not falling back",
				"peer", domain, "reason", fe.Reason, "err", fe.Err, "smtp_protection", err)
			return fmt.Errorf("%w: %v", ErrUnprotectedFallback, fe)
		}
	}
	s.Stats.Fallback(domain, fe.Reason)
	s.Log.Warn("line: fallback to SMTP", "peer", domain, "reason", fe.Reason, "err", fe.Err, "smtp_protection", how)
	return s.Fallback.Send(ctx, from, rcpt, raw)
}

func (s *Sender) cooling(addr string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.cooldown[addr]
	if ok && s.now().Before(until) {
		return until, true
	}
	delete(s.cooldown, addr)
	return time.Time{}, false
}

func (s *Sender) setCooling(addr string) {
	s.mu.Lock()
	if s.cooldown == nil {
		s.cooldown = map[string]time.Time{}
	}
	s.cooldown[addr] = s.now().Add(Cooldown)
	s.mu.Unlock()
}
