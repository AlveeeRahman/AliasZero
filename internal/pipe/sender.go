package pipe

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"time"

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
	t, err := s.Resolver.Lookup(ctx, d)
	switch {
	case errors.Is(err, ErrNotPublished):
		s.Stats.add(statPlainNoKey)
		return s.Next.Send(ctx, from, rcpt, raw)
	case err != nil:
		// Mail is not held back because a lookup failed. The other end
		// still gets it, over the relay's TLS, as before this feature.
		s.log().Warn("pipe: lookup failed, sending unsealed", "domain", d, "err", err)
		s.Stats.add(statPlainLookupError)
		return s.Next.Send(ctx, from, rcpt, raw)
	case t.Seal == nil:
		s.Stats.add(statPlainNoKey)
		return s.Next.Send(ctx, from, rcpt, raw)
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	sealed, err := Seal(t.Seal, from, rcpt, raw, s.Signer, now)
	if err != nil {
		s.log().Warn("pipe: sealing failed, sending unsealed", "domain", d, "err", err)
		s.Stats.add(statPlainLookupError)
		return s.Next.Send(ctx, from, rcpt, raw)
	}
	s.log().Info("pipe: sealed", "domain", d, "key", t.Seal.ID(), "trust", string(t.Source))
	s.Stats.add(statSealed)
	return s.Next.Send(ctx, from, rcpt, sealed)
}
