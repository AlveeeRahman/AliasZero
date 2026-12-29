package pipe

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// Looker finds what this instance trusts about a domain. *Resolver is one.
type Looker interface {
	Lookup(ctx context.Context, domain string) (Trust, error)
}

// Sealer wraps the SMTP sender. Mail to a domain that publishes a sealing
// key this instance trusts goes out sealed to that key. All other mail
// goes out as it is.
type Sealer struct {
	Next     relay.Sender
	Resolver Looker
	// Signer is this instance's Line key. It signs what it seals, so the
	// other end can tell the mail came from this domain's AliasZero. Nil
	// seals unsigned.
	Signer ed25519.PrivateKey
	Log    *slog.Logger
	Now    func() time.Time
	Stats  *Stats
}

func (s *Sealer) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

// Send seals when it can, then hands the mail to Next.
func (s *Sealer) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	d := domainOf(rcpt)
	if d == "" || s.Resolver == nil {
		return s.Next.Send(ctx, from, rcpt, raw)
	}
	t, err := s.Resolver.Lookup(WithKeep(ctx), d)
	switch {
	case errors.Is(err, ErrTrustConflict), errors.Is(err, ErrDANEUnavailable):
		// The domain's two checked sources disagree on its key, so the
		// message is neither sealed to a key that may be someone else's
		// nor sent plain. It waits and is tried again.
		s.log().Warn("pipe: the domain's keys can't be settled now, not sending", "domain", d, "err", err)
		s.Stats.add(statRefused)
		return fmt.Errorf("%w: %v", ErrSealFailed, err)
	case errors.Is(err, ErrNotPublished):
		s.Stats.add(statPlainNoKey)
		return s.Next.Send(ctx, from, rcpt, raw)
	case err != nil:
		// Mail is not held back because a lookup failed. The other end
		// still gets it, over the relay's TLS, as before this feature.
		s.log().Warn("pipe: lookup failed, sending unsealed", "domain", d, "err", err)
		s.Stats.add(statPlainLookupError)
		return s.Next.Send(ctx, from, rcpt, raw)
	case t.Seal == nil && t.PolicyMissing && t.Signed:
		// The domain's DNSSEC signed records show it runs AliasZero, but its
		// sealing key can't be learned now (its TXT answer is unknown or its
		// policy can't be fetched). Its keys are unknown, not absent, so the
		// message waits and is tried again rather than going plain.
		s.log().Warn("pipe: the domain's sealing key is unknown now, mail to it waits", "domain", d)
		s.Stats.add(statRefused)
		return fmt.Errorf("%w: %v", ErrSealFailed, ErrPolicyUnavailable)
	case t.Seal == nil:
		s.Stats.add(statPlainNoKey)
		return s.Next.Send(ctx, from, rcpt, raw)
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	// The relay's private result field is for our own SMTP sender only, so
	// it never goes inside a sealed envelope.
	_, plain := authctx.Take(raw)
	sealed, err := Seal(t.Seal, from, rcpt, plain, s.Signer, now)
	if err != nil {
		// The domain publishes a sealing key this server trusts, so the
		// message is never sent plain instead. It waits and is tried again.
		// Guard relies on this when it lets a Line fallback through.
		s.log().Warn("pipe: sealing failed, not sending", "domain", d, "err", err)
		s.Stats.add(statRefused)
		return fmt.Errorf("%w: %v", ErrSealFailed, err)
	}
	s.log().Info("pipe: sealed", "domain", d, "key", t.Seal.ID(), "trust", string(t.Source))
	s.Stats.add(statSealed)
	return s.Next.Send(ctx, from, rcpt, sealed)
}

// ErrSealFailed is returned when mail to a domain with a trusted sealing
// key could not be sealed. Nothing was sent.
var ErrSealFailed = errors.New("pipe: could not seal mail to a domain that publishes a sealing key")

// Guard wraps the Line fallback check (line.Sender.Guard). A fallback to a
// domain that publishes a sealing key this server trusts goes out sealed by
// the Sealer, which never sends it plain, so it counts as protected however
// the domain's MX is set up. For any other domain next decides. A nil next
// lets every fallback through, as line.Sender does with no Guard.
func Guard(l Looker, next func(context.Context, string) (string, error)) func(context.Context, string) (string, error) {
	return func(ctx context.Context, domain string) (string, error) {
		if t, err := l.Lookup(WithKeep(ctx), domain); err == nil && t.Seal != nil {
			return "AliasZero sealed envelope, key " + t.Seal.ID(), nil
		}
		if next == nil {
			return "not checked (ALIASZERO_LINE_FALLBACK=any)", nil
		}
		return next(ctx, domain)
	}
}
