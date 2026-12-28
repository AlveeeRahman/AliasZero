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
	"sync"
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
	// EdgeAuthServ is the authserv-id of the receiving edge whose
	// Authentication-Results header is trusted for unsigned sealed mail.
	// Empty means Cloudflare Email Routing's, mx.cloudflare.net, the same
	// one the relay trusts.
	EdgeAuthServ string
	Log          *slog.Logger
	Now          func() time.Time
	Stats        *Stats

	seen replayCache
}

// DefaultEdgeAuthServ is the authserv-id Cloudflare Email Routing writes.
const DefaultEdgeAuthServ = "mx.cloudflare.net"

func (o *Opener) edge() string {
	if o.EdgeAuthServ != "" {
		return strings.ToLower(o.EdgeAuthServ)
	}
	return DefaultEdgeAuthServ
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
	var tmp *tempError
	switch {
	case errors.As(err, &tmp):
		// The sender's keys could not be looked up just now. A temporary
		// error makes the sender try again, so nothing is lost and nothing
		// is let through unchecked.
		o.log().Warn("pipe: sealed message waits, sender lookup failed", "rcpt_domain", domainOf(rcpt), "err", tmp.err)
		return "", errors.New("sealed message can't be checked now, try again later")
	case err != nil:
		o.Stats.add(statRefused)
		o.log().Warn("pipe: sealed message refused", "rcpt_domain", domainOf(rcpt), "err", err)
		return "", rejectSealed
	}
	now := o.now()
	if o.seen.has(inner.Seen, now) {
		// The same envelope again, as a retry after a lost answer or a copy
		// someone recorded. It was handed on the first time, so it is
		// dropped with a success answer, as the relay drops a duplicate
		// (RFC 9180 section 9.7.3: HPKE itself has no replay protection).
		o.log().Info("pipe: sealed message already opened, dropped", "rcpt_domain", domainOf(rcpt), "key", inner.KeyID)
		return relay.Dropped, nil
	}
	o.Stats.add(statOpened)
	envFrom := from
	if ah.signed {
		envFrom = inner.From
	}
	res, err := o.Next.Handle(ctx, envFrom, rcpt, append(ah.header, inner.Raw...))
	if err == nil {
		// Marked only once the message was taken, so a retry after a
		// temporary failure still goes through.
		o.seen.add(inner.Seen, inner.Sent.Add(MaxAge+time.Hour), now)
	}
	return res, err
}

func (o *Opener) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// tempError is a check that could not be made now and may pass later.
type tempError struct{ err error }

func (e *tempError) Error() string { return e.err.Error() }

// replayCache remembers opened envelopes until they would be too old to
// open anyway. It lives in memory, so after a restart the relay's own
// duplicate check by Message-ID is what stops a copy.
type replayCache struct {
	mu sync.Mutex
	m  map[[32]byte]time.Time
}

// maxReplayEntries bounds the memory the cache uses.
const maxReplayEntries = 200000

func (c *replayCache) has(id [32]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	until, ok := c.m[id]
	return ok && now.Before(until)
}

func (c *replayCache) add(id [32]byte, until, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[[32]byte]time.Time{}
	}
	if len(c.m) >= maxReplayEntries {
		for k, u := range c.m {
			if !now.Before(u) {
				delete(c.m, k)
			}
		}
		// Still full: drop the entries closest to running out. They are
		// also the ones the age limit refuses soonest.
		for len(c.m) >= maxReplayEntries {
			var oldest [32]byte
			first := true
			var min time.Time
			for k, u := range c.m {
				if first || u.Before(min) {
					oldest, min, first = k, u, false
				}
			}
			delete(c.m, oldest)
		}
	}
	c.m[id] = until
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
	now := o.now()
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

	// What the sender's domain publishes decides how the message is
	// checked. A domain that publishes a Line key signs everything it
	// seals, so mail from it must carry good signatures: an unsigned copy
	// is one whose signatures were dropped, and is refused. Only a domain
	// that publishes no key may send unsigned (or signed with a key that
	// can't be found), and then the receiving edge's DMARC result decides.
	var t Trust
	known := false
	if o.Resolver != nil {
		var lerr error
		t, lerr = o.Resolver.Lookup(ctx, sd)
		switch {
		case lerr == nil:
			known = t.LineKey != nil
		case errors.Is(lerr, ErrNotPublished):
		default:
			return nil, checked{}, &tempError{fmt.Errorf("looking up %s: %w", sd, lerr)}
		}
	}
	if known {
		if !inner.Signed() {
			return nil, checked{}, fmt.Errorf("unsigned sealed message from %s, which publishes a Line key", sd)
		}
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

	// No key to check with. The outer From is the same address as the one
	// inside, so the edge's DMARC result for the outer message is the
	// result for the sender. Only the edge's own header counts, and only
	// when no other header claims its authserv-id (RFC 8601 sections 5 and
	// 7.1), and it must say DMARC pass for this very domain. It is copied
	// on top of the message inside, where the relay reads it.
	ar, ok := edgeDMARCPass(raw, o.edge(), sd)
	if !ok {
		return nil, checked{}, errors.New("sealed message with no key to check and no DMARC pass from the receiving edge")
	}
	return inner, checked{header: []byte("Authentication-Results: " + ar + "\r\n")}, nil
}

// edgeDMARCPass returns the topmost Authentication-Results value, unfolded,
// when the edge named by authserv wrote it, no lower header claims the same
// authserv-id, and it gives dmarc=pass with header.from equal to domain.
func edgeDMARCPass(raw []byte, authserv, domain string) (string, bool) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", false
	}
	vals := textproto.MIMEHeader(m.Header).Values("Authentication-Results")
	if len(vals) == 0 || authServID(vals[0]) != authserv {
		return "", false
	}
	for _, v := range vals[1:] {
		if authServID(v) == authserv {
			return "", false
		}
	}
	top := strings.Join(strings.Fields(vals[0]), " ")
	parts := strings.Split(strings.ToLower(top), ";")
	for _, p := range parts[1:] {
		v, found := strings.CutPrefix(strings.TrimSpace(p), "dmarc=")
		if !found {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 || f[0] != "pass" {
			return "", false
		}
		for _, w := range f[1:] {
			if hf, ok := strings.CutPrefix(w, "header.from="); ok && strings.Trim(hf, `"`) == strings.ToLower(domain) {
				return top, true
			}
		}
		return "", false
	}
	return "", false
}

// authServID is the authserv-id that opens an Authentication-Results
// value, in lower case.
func authServID(v string) string {
	head, _, _ := strings.Cut(strings.ToLower(v), ";")
	if f := strings.Fields(head); len(f) > 0 {
		return f[0]
	}
	return ""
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
