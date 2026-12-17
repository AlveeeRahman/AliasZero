package pipe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/textproto"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// Handler is what the relay offers the inbound route and the Line server.
type Handler interface {
	Handle(ctx context.Context, from, rcpt string, raw []byte) (relay.Result, error)
}

// MaxAge bounds how old a sealed message may be when it arrives. SMTP
// retries give up after about five days, so a week covers every honest
// delay and stops very old sealed mail being replayed.
const MaxAge = 7 * 24 * time.Hour

// Opener opens sealed mail before the relay sees it. Mail that is not
// sealed passes through untouched.
type Opener struct {
	Next     Handler
	Keys     Keys
	Resolver Looker
	// Domain is this instance's own domain, the authserv-id of the
	// Authentication-Results header it adds.
	Domain string
	Log    *slog.Logger
	Now    func() time.Time
	Stats  *Stats
}

// rejectSealed is the one reason a bounce gives for any sealed message that
// can't be used. The detail stays in the local log. A bounce that said which
// check failed would tell an attacker which guess was closer (the CCS 2026
// paper on email encryption shows how such answers leak plaintext).
var rejectSealed = relay.Rejected{Reason: "sealed message could not be accepted"}

func (o *Opener) log() *slog.Logger {
	if o.Log != nil {
		return o.Log
	}
	return slog.New(slog.DiscardHandler)
}

// Handle opens a sealed message, checks who sent it, and hands the message
// inside to Next.
func (o *Opener) Handle(ctx context.Context, from, rcpt string, raw []byte) (relay.Result, error) {
	if !IsSealed(raw) {
		return o.Next.Handle(ctx, from, rcpt, raw)
	}
	inner, ah, err := o.open(ctx, rcpt, raw)
	if err != nil {
		o.Stats.add(statRefused)
		o.log().Warn("pipe: sealed message refused", "rcpt_domain", domainOf(rcpt), "err", err)
		return "", rejectSealed
	}
	o.Stats.add(statOpened)
	envFrom := from
	if ah.signed {
		envFrom = inner.From
	}
	return o.Next.Handle(ctx, envFrom, rcpt, append(ah.header, inner.Raw...))
}

type checked struct {
	signed bool
	header []byte
}

func (o *Opener) open(ctx context.Context, rcpt string, raw []byte) (*Inner, checked, error) {
	keys, err := o.Keys.Load()
	if err != nil {
		return nil, checked{}, fmt.Errorf("loading sealing keys: %w", err)
	}
	inner, err := Open(keys, rcpt, raw)
	if err != nil {
		return nil, checked{}, err
	}
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	if inner.Sent.Before(now.Add(-MaxAge)) || inner.Sent.After(now.Add(time.Hour)) {
		return nil, checked{}, fmt.Errorf("sent time %s is out of range", inner.Sent.Format(time.RFC3339))
	}
	outerFrom := OuterFrom(raw)
	innerHeaderFrom := headerFrom(inner.Raw, "")
	if innerHeaderFrom == "" || !strings.EqualFold(outerFrom, innerHeaderFrom) {
		return nil, checked{}, fmt.Errorf("outer From %q does not match the From inside", outerFrom)
	}
	sd := domainOf(inner.From)
	if sd != domainOf(innerHeaderFrom) {
		return nil, checked{}, errors.New("sealed sender and From header are in different domains")
	}

	if inner.Signed() && o.Resolver != nil {
		t, lerr := o.Resolver.Lookup(ctx, sd)
		if lerr == nil && t.LineKey != nil {
			if !inner.VerifiedBy(t.LineKey) {
				return nil, checked{}, fmt.Errorf("signature does not check with the %s key of %s", t.Source, sd)
			}
			how := "Ed25519"
			if t.PQKey != nil {
				if !inner.VerifiedByPQ(t.PQKey) {
					return nil, checked{}, fmt.Errorf("ML-DSA signature missing or wrong for the pq-key of %s", sd)
				}
				how = "Ed25519 and ML-DSA-65"
			}
			h := fmt.Appendf(nil, "Authentication-Results: %s; none (AliasZero sealed mail, signed %s by the %s key of %s)\r\n",
				o.Domain, how, t.Source, sd)
			return inner, checked{signed: true, header: h}, nil
		}
		// No key to check the signature with: fall through and rely on
		// the outer message's DMARC result, as for unsigned mail.
	}

	// Unsigned, or signed by a domain whose key can't be found. The outer
	// message's From is the same address as the one inside, so the
	// receiving server's DMARC result for the outer message is the result
	// for the sender. It is copied on top of the message inside, where the
	// relay reads it. Any Authentication-Results the sender put inside sit
	// lower and are not read.
	ar := topAuthResults(raw)
	if ar == "" {
		return nil, checked{}, errors.New("unsigned sealed message with no Authentication-Results from the receiving server")
	}
	return inner, checked{header: []byte("Authentication-Results: " + ar + "\r\n")}, nil
}

// topAuthResults is the value of the topmost Authentication-Results header,
// unfolded.
func topAuthResults(raw []byte) string {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	v := textproto.MIMEHeader(m.Header).Values("Authentication-Results")
	if len(v) == 0 {
		return ""
	}
	return strings.Join(strings.Fields(v[0]), " ")
}

// Stats counts what the pipe did, for aliaszero doctor and /metrics. A nil
// *Stats counts nothing.
type Stats struct {
	n [statCount]atomic.Int64
}

const (
	statSealed = iota
	statPlainNoKey
	statPlainLookupError
	statOpened
	statRefused
	statCount
)

func (s *Stats) add(i int) {
	if s != nil {
		s.n[i].Add(1)
	}
}

// Snapshot returns the counts by name.
func (s *Stats) Snapshot() map[string]int64 {
	if s == nil {
		return nil
	}
	return map[string]int64{
		"sealed":             s.n[statSealed].Load(),
		"plain_no_key":       s.n[statPlainNoKey].Load(),
		"plain_lookup_error": s.n[statPlainLookupError].Load(),
		"opened":             s.n[statOpened].Load(),
		"refused":            s.n[statRefused].Load(),
	}
}
