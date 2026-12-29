package pipe

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"

	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/store"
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
	// Replay keeps the sealed mail already opened. Nil keeps the list in
	// memory, which a restart empties.
	Replay ReplayList

	mem memReplay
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
	seen := inner.Seen
	if inner.Signed() {
		// Signed mail is known by what was signed, so a copy sealed again
		// with a new envelope (by someone holding the plaintext or a copied
		// sealing key) is caught as well.
		seen = sha256.Sum256(signedMessage(inner.From, inner.Rcpt, inner.Sent, inner.Raw))
	}
	until := inner.Sent.Add(MaxAge + time.Hour)
	state, err := o.replay().ClaimSealed(ctx, seen, inner.From, until, now)
	switch {
	case errors.Is(err, store.ErrSealedListFull):
		o.log().Warn("pipe: the list of opened sealed mail is full, sealed message waits", "rcpt_domain", domainOf(rcpt))
		return "", errors.New("sealed message can't be taken now, try again later")
	case err != nil:
		o.log().Error("pipe: the list of opened sealed mail can't be read, sealed message waits", "rcpt_domain", domainOf(rcpt), "err", err)
		return "", errors.New("sealed message can't be checked now, try again later")
	case state == store.SealedDone:
		// The same envelope again, as a retry after a lost answer or a copy
		// someone recorded. It was handed on the first time, so it is
		// dropped with a success answer, as the relay drops a duplicate
		// (RFC 9180 section 9.7.3: HPKE itself has no replay protection).
		o.log().Info("pipe: sealed message already opened, dropped", "rcpt_domain", domainOf(rcpt), "key", inner.KeyID)
		return relay.Dropped, nil
	case state == store.SealedTaken:
		// A second copy that arrived while the first is still being
		// handled. It waits, and its retry finds the first one done.
		o.log().Info("pipe: sealed message is being handled now, copy waits", "rcpt_domain", domainOf(rcpt), "key", inner.KeyID)
		return "", relay.ErrInFlight
	}
	o.Stats.add(statOpened)
	envFrom := from
	if ah.signed {
		envFrom = inner.From
	}
	res, err := o.Next.Handle(ctx, envFrom, rcpt, append(ah.header, inner.Raw...))
	// The claim is settled even when the request was cancelled, so it never
	// stands in the way of a retry longer than SealedTakeover.
	sctx := context.WithoutCancel(ctx)
	if err == nil && res != relay.Forwarded && res != relay.Replied && res != relay.Held {
		// Dropped: a loop, a blocked sender, a report or a duplicate. A copy
		// of it is dropped again the same way, and the relay's own checks
		// stop a repeat of a report, so no row is kept. Otherwise mail that
		// is dropped without counting against any limit could fill the list.
		if rerr := o.replay().ReleaseSealed(sctx, seen); rerr != nil {
			o.log().Error("pipe: claim on a dropped sealed message not released", "rcpt_domain", domainOf(rcpt), "err", rerr)
		}
		return res, nil
	}
	if err == nil {
		// Marked done only once the message was taken, so a retry after a
		// temporary failure still goes through.
		if ferr := o.replay().FinishSealed(sctx, seen); ferr != nil {
			// The relay's own duplicate check by Message-ID still stops a
			// copy, so the mail that was taken is not failed for this.
			o.log().Error("pipe: opened sealed message not marked done", "rcpt_domain", domainOf(rcpt), "err", ferr)
		}
		return res, nil
	}
	if rerr := o.replay().ReleaseSealed(sctx, seen); rerr != nil {
		o.log().Error("pipe: claim on a sealed message not released, its retry waits up to 15 minutes", "rcpt_domain", domainOf(rcpt), "err", rerr)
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

// ReplayList is the list of sealed mail already opened. *store.Store keeps
// it in the database, so a restart does not empty it.
type ReplayList interface {
	ClaimSealed(ctx context.Context, id [32]byte, sender string, until, now time.Time) (string, error)
	FinishSealed(ctx context.Context, id [32]byte) error
	ReleaseSealed(ctx context.Context, id [32]byte) error
}

func (o *Opener) replay() ReplayList {
	if o.Replay != nil {
		return o.Replay
	}
	return &o.mem
}

// memReplay is the list in memory, used when an Opener has no Replay. It
// follows the same rules as the database list but is empty after a
// restart, so a production Opener always gets the store.
type memReplay struct {
	mu sync.Mutex
	m  map[[32]byte]memEntry
}

type memEntry struct {
	state        string
	until, taken time.Time
}

func (c *memReplay) ClaimSealed(_ context.Context, id [32]byte, _ string, until, now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[[32]byte]memEntry{}
	}
	if e, ok := c.m[id]; ok && now.Before(e.until) {
		if e.state == store.SealedDone {
			return store.SealedDone, nil
		}
		if now.Sub(e.taken) < store.SealedTakeover {
			return store.SealedTaken, nil
		}
	}
	if len(c.m) >= store.SealedMax {
		for k, e := range c.m {
			if !now.Before(e.until) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= store.SealedMax {
			return "", store.ErrSealedListFull
		}
	}
	c.m[id] = memEntry{state: store.SealedTaken, until: until, taken: now}
	return "", nil
}

func (c *memReplay) FinishSealed(_ context.Context, id [32]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[id]; ok {
		e.state = store.SealedDone
		c.m[id] = e
	}
	return nil
}

func (c *memReplay) ReleaseSealed(_ context.Context, id [32]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[id]; ok && e.state == store.SealedTaken {
		delete(c.m, id)
	}
	return nil
}

// signedBy reports whether the message carries good signatures by the
// domain's Line key and, when its policy names one, its ML-DSA key.
func signedBy(inner *Inner, t Trust) bool {
	if !inner.VerifiedBy(t.LineKey) {
		return false
	}
	return t.PQKey == nil || inner.VerifiedByPQ(t.PQKey)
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
	// Domains are compared and looked up in their ASCII form, so the
	// UTF-8 spelling of a domain can't get past the rules for its punycode
	// spelling.
	sd := asciiDomain(domainOf(inner.From))
	if sd != asciiDomain(domainOf(innerHeaderFrom)) {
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
	linePeer := fromLinePeer(ctx, sd)
	if o.Resolver != nil {
		var lerr error
		t, lerr = o.Resolver.Lookup(ctx, sd)
		switch {
		case lerr == nil && t.LineKey == nil && t.PolicyMissing && !linePeer:
			// The domain signals a policy that can't be read now. Its keys
			// are unknown, not absent, so this is not judged as unsigned
			// mail from a domain without keys.
			return nil, checked{}, &tempError{fmt.Errorf("the policy of %s can't be fetched", sd)}
		case lerr == nil:
			known = t.LineKey != nil
		case errors.Is(lerr, ErrNotPublished):
		case linePeer:
			// The lookup failed, but the mail came over Line from this
			// domain's pinned or published key, which is proof enough.
		default:
			return nil, checked{}, &tempError{fmt.Errorf("looking up %s: %w", sd, lerr)}
		}
	}
	if known {
		if !inner.Signed() {
			return nil, checked{}, fmt.Errorf("unsigned sealed message from %s, which publishes a Line key", sd)
		}
		if !signedBy(inner, t) {
			// The domain may have just replaced its Line key while this
			// server still holds the old one. It is looked up once more,
			// past the cache, and the mail is taken if the fresh key checks.
			// Otherwise the answer is temporary, so a key change never
			// bounces the domain's genuine mail.
			rc, ok := o.Resolver.(interface {
				Recheck(context.Context, string) (Trust, error)
			})
			if !ok {
				return nil, checked{}, &tempError{fmt.Errorf("signature does not check with the %s key of %s", t.Source, sd)}
			}
			fresh, ferr := rc.Recheck(ctx, sd)
			if ferr != nil || fresh.LineKey == nil || !signedBy(inner, fresh) {
				return nil, checked{}, &tempError{fmt.Errorf("signature does not check with the %s key of %s, also after looking it up again", t.Source, sd)}
			}
			t = fresh
		}
		how := "Ed25519"
		if t.PQKey != nil {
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
	if linePeer {
		// Handed over on Line by the peer of this very domain, on a
		// connection checked against its pinned or published key, with
		// a From in its domain (the Line server checks that). The peer
		// publishes no policy key to check a signature with, so the
		// connection is the proof.
		h := fmt.Appendf(nil, "Authentication-Results: %s; none (AliasZero sealed mail over Line from peer %s)\r\n", o.Domain, sd)
		return inner, checked{header: h}, nil
	}
	ar, ok := relay.EdgeDMARCPass(raw, o.edge(), sd)
	if !ok {
		return nil, checked{}, errors.New("sealed message with no key to check and no DMARC pass from the receiving edge")
	}
	return inner, checked{header: []byte("Authentication-Results: " + ar + "\r\n")}, nil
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

// fromLinePeer reports whether ctx says the mail came over Line from a peer
// that proved sd, or a parent domain of it.
func fromLinePeer(ctx context.Context, sd string) bool {
	for _, p := range line.PeersOf(ctx) {
		p = asciiDomain(p)
		if sd == p || strings.HasSuffix(sd, "."+p) {
			return true
		}
	}
	return false
}

// asciiDomain is d in lower-case ASCII (A-label) form. A name that does not
// convert is kept as it is, and then matches no published name.
func asciiDomain(d string) string {
	if a, err := idna.Lookup.ToASCII(d); err == nil {
		return strings.ToLower(a)
	}
	return strings.ToLower(d)
}
