package pipe

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
	"github.com/AlveeeRahman/AliasZero/internal/safenet"
)

// Source says where a domain's Line pin came from.
type Source string

const (
	SourcePinned Source = "pinned" // ALIASZERO_LINE_PEERS, set by hand
	SourceDANE   Source = "dane"   // a DNSSEC validated TLSA record
	SourcePolicy Source = "policy" // the HTTPS policy file
)

// Trust is what this instance believes about another domain.
type Trust struct {
	Domain string
	Pin    string
	Source Source
	// LineKey is the Line public key when the policy file names one that
	// has Pin. It checks the signatures on sealed mail from the domain.
	LineKey ed25519.PublicKey
	// PQKey is the domain's ML-DSA key from the same policy, nil for a
	// policy from before 2.1.0. When set, sealed mail from the domain must
	// carry a good ML-DSA signature as well as the Ed25519 one.
	PQKey *mldsa.PublicKey
	// Seal is the key to seal mail to the domain with, nil when it
	// publishes none this instance trusts.
	Seal *SealPublic
	// Note is a warning for the logs and aliaszero pipe check, such as a
	// policy whose Line key disagrees with the DANE record.
	Note string
	// PolicyMissing says the domain signals a policy (its TXT record), but
	// none could be fetched and none is cached. Its keys are then unknown,
	// not absent. It is also set when the TXT answer itself is unknown (a
	// failed lookup, or "no record" without DNSSEC validation) and Signed
	// is true.
	PolicyMissing bool
	// Signed says the domain's Line SRV and TLSA records are DNSSEC
	// validated, so it is known to run AliasZero even when its policy
	// can't be read now.
	Signed bool
}

// ErrNotPublished means the domain publishes no owner-pipe record and no
// Line pin is set for it by hand.
var ErrNotPublished = errors.New("pipe: domain publishes no _aliaszero TXT record or Line TLSA record")

// ErrTrustConflict means the domain's DNSSEC validated Line key (DANE) and
// its HTTPS policy name different Line keys. One of them is not the
// domain's own, and this server can't tell which, so mail to the domain is
// held and tried again rather than sent plain or sealed to a key that may
// be someone else's.
var ErrTrustConflict = errors.New("pipe: the domain's DANE record and its policy name different Line keys")

// ErrDANEUnavailable means the domain publishes a policy and a DNSSEC
// signed zone, but the validating resolver gave an error (a bogus or
// missing answer) for its Line SRV or TLSA record. RFC 7672 sections 2.1.1
// and 2.2 delay delivery then, rather than going on without DANE, so the
// mail waits and the lookup is tried again.
var ErrDANEUnavailable = errors.New("pipe: the domain's DANE records could not be checked")

// ErrPolicyUnavailable means the domain signals a policy that could not be
// fetched, with none cached and no pin. Mail to it goes as before (RFC 8461
// section 3.3), but sealed mail from it can't be checked and waits.
var ErrPolicyUnavailable = errors.New("pipe: the domain signals a policy that could not be fetched")

// Resolver finds and caches the Trust for a domain. The zero value works
// with the system resolver, no DANE and the default HTTPS client.
type Resolver struct {
	// Pinned maps a domain to a pin set by hand. A pin set by hand always
	// wins over DNS and HTTPS.
	Pinned map[string]string
	// LookupTXT replaces the lookup of the _aliaszero TXT record, and its
	// answers are taken as validated, the way a resolver named in the
	// settings is trusted as given. Left nil, the record is asked of DANE's
	// validating resolver, whose AD bit says whether a "no record" answer
	// counts, or of the system resolver when DANE is off.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	// DANE answers SRV and TLSA queries with DNSSEC validation. Nil turns
	// DANE off.
	DANE interface {
		SRV(ctx context.Context, domain string) ([]*net.SRV, error)
		Pins(ctx context.Context, name string) ([]string, error)
	}
	// Fetch gets a policy file. Nil uses FetchPolicy.
	Fetch func(ctx context.Context, domain string) ([]byte, error)
	// NegativeTTL is how long "publishes nothing" is kept, 1 hour by
	// default. A positive answer is kept for the policy's max_age, at most
	// MaxCache.
	NegativeTTL time.Duration
	Now         func() time.Time
	Log         *slog.Logger
	// Keep is a folder where fetched policies are kept, so they still count
	// after a restart. Empty keeps them in memory only.
	Keep string
	// Notify, when set, sends the owner a short note (relay.NoteOwner). The
	// text holds no address.
	Notify func(ctx context.Context, kind, subject, text string)

	mu        sync.Mutex
	cache     map[string]entry
	rechecked map[string]time.Time // when Recheck last asked DNS for a domain
}

// MaxCache bounds how long a positive answer is kept before DNS is asked
// again. The policy itself is kept for its max_age and fetched again only
// when the TXT id changes, as RFC 8461 sections 3.2 and 3.3 do for MTA-STS.
const MaxCache = time.Hour

type entry struct {
	trust    Trust
	err      error
	signalID string
	policy   *Policy
	until    time.Time
	stale    time.Time // a policy may still be used until here if a refetch fails
}

// SRV names, the same as internal/line uses.
const (
	srvService = "aliaszero-line"
	srvProto   = "udp"
)

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Resolver) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.DiscardHandler)
}

// MaxCacheEntries bounds the cache. A Line peer names the domain to look up
// in its envelope sender, so without a bound a stream of made-up domains
// would grow the cache, negative answers included, without end.
const MaxCacheEntries = 10000

// ErrBadDomain means the name is not a host name, so nothing is looked up.
// Such a name can publish nothing, so it is also ErrNotPublished.
var ErrBadDomain = fmt.Errorf("%w: not a domain name", ErrNotPublished)

// hostName reports whether d is a DNS host name with at least two labels:
// letters, digits, hyphens and underscores, labels of 1 to 63 octets, 253
// at most in all (RFC 1035 section 2.3.4). Anything else could never have
// an _aliaszero record and must not reach DNS or a URL.
func hostName(d string) bool {
	if len(d) == 0 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// Lookup returns the Trust for domain, ErrNotPublished, or a lookup error.
// Lookup errors are not cached, so the next message asks again.
func (r *Resolver) Lookup(ctx context.Context, domain string) (Trust, error) {
	domain = asciiDomain(strings.TrimSuffix(domain, "."))
	if !hostName(domain) {
		return Trust{}, ErrBadDomain
	}
	now := r.now()
	r.mu.Lock()
	old, had := r.cache[domain]
	r.mu.Unlock()
	if had && now.Before(old.until) {
		return old.trust, old.err
	}
	if !had {
		old, had = r.loadKept(domain, now)
	}
	e, err := r.resolve(ctx, domain, old, had)
	if err != nil {
		return Trust{}, err
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]entry{}
	}
	if _, ok := r.cache[domain]; !ok && len(r.cache) >= MaxCacheEntries {
		r.evict(now)
	}
	r.cache[domain] = e
	r.mu.Unlock()
	return e.trust, e.err
}

// evict makes room in a full cache: expired entries go first, then "publishes
// nothing" answers, then any. It holds r.mu. A dropped entry is only looked
// up again, so this changes no answer. A pin set by hand in Pinned is
// applied again on that lookup.
func (r *Resolver) evict(now time.Time) {
	for d, e := range r.cache {
		if !now.Before(e.until) && !now.Before(e.stale) {
			delete(r.cache, d)
		}
	}
	for d, e := range r.cache {
		if len(r.cache) < MaxCacheEntries*9/10 {
			return
		}
		if e.err != nil {
			delete(r.cache, d)
		}
	}
	for d := range r.cache {
		if len(r.cache) < MaxCacheEntries*9/10 {
			return
		}
		delete(r.cache, d)
	}
}

// cached is how many domains the cache holds (tests).
func (r *Resolver) cached() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.cache)
}

// Forget drops what is cached for a domain, for aliaszero pipe check and
// tests.
func (r *Resolver) Forget(domain string) {
	r.mu.Lock()
	delete(r.cache, strings.ToLower(domain))
	r.mu.Unlock()
}

// RecheckEvery is how often Recheck may look a domain up past the cache.
const RecheckEvery = time.Minute

// Recheck looks the domain up again past the cache, for a key that does not
// match the one cached: the domain may have just replaced its Line key. It
// asks DNS at most once every RecheckEvery for each domain, so a stream of
// wrong keys can't make this server ask DNS and fetch the policy without
// end; in between it gives the cached answer. A kept policy that has not
// run out still counts (RFC 8461 section 3.3), so a failed lookup does not
// drop it.
func (r *Resolver) Recheck(ctx context.Context, domain string) (Trust, error) {
	d := asciiDomain(strings.TrimSuffix(domain, "."))
	if !hostName(d) {
		return Trust{}, ErrBadDomain
	}
	now := r.now()
	r.mu.Lock()
	if last, ok := r.rechecked[d]; !ok || !now.Before(last.Add(RecheckEvery)) {
		if r.rechecked == nil {
			r.rechecked = map[string]time.Time{}
		}
		if len(r.rechecked) >= MaxCacheEntries {
			for k, v := range r.rechecked {
				if !now.Before(v.Add(RecheckEvery)) {
					delete(r.rechecked, k)
				}
			}
		}
		if len(r.rechecked) < MaxCacheEntries {
			r.rechecked[d] = now
			if e, ok := r.cache[d]; ok {
				// Run the entry out, but keep it: its policy may still be
				// needed if the new lookup fails.
				e.until = time.Time{}
				r.cache[d] = e
			}
		}
	}
	r.mu.Unlock()
	return r.Lookup(ctx, d)
}

func (r *Resolver) resolve(ctx context.Context, domain string, old entry, had bool) (entry, error) {
	now := r.now()
	e := entry{}

	// The policy, if the domain signals one. RFC 8461 section 3.1 says the
	// absence of a usable TXT record is not enough to drop a cached policy,
	// and section 3.3 that a cached policy that has not run out is still
	// applied when no new one can be found. So a failed or forged TXT answer
	// (an error or "no such name") keeps the cached policy until its max_age
	// ends.
	sigID, validated, err := r.signal(ctx, domain)
	// Without a cached policy, the TXT answer is unknown when the lookup
	// failed or when it says "no record" without DNSSEC validation. Unknown
	// is never taken as "no policy": the DANE records below decide.
	unknown := err != nil || sigID == "" && !validated
	cached := had && old.policy != nil && now.Before(old.stale)
	var pol *Policy
	var replaced *Policy // a kept policy that a fetched one with another Line key replaces
	switch {
	case err != nil && cached:
		r.log().Warn("pipe: TXT lookup failed, using the cached policy", "domain", domain, "err", err)
		e.signalID, pol, e.stale = old.signalID, old.policy, old.stale
	case err != nil:
		// Nothing kept: the DANE records below decide.
	case sigID == "" && cached:
		r.log().Warn("pipe: no _aliaszero TXT record, using the cached policy until it runs out", "domain", domain)
		e.signalID, pol, e.stale = old.signalID, old.policy, old.stale
	case sigID != "":
		e.signalID = sigID
		if had && old.policy != nil && old.signalID == sigID && now.Before(old.stale) {
			pol, e.stale = old.policy, old.stale
		} else {
			p, body, ferr := r.fetchPolicy(ctx, domain)
			switch {
			case ferr == nil:
				if had && old.policy != nil && now.Before(old.stale) && old.policy.LinePin() != p.LinePin() {
					replaced = old.policy
				}
				pol = p
				e.stale = now.Add(p.MaxAge)
				r.saveKept(ctx, domain, sigID, body, now)
			case had && old.policy != nil && now.Before(old.stale):
				// RFC 8461 section 3.3 keeps using a cached policy
				// when a new one can't be fetched, so blocking the fetch
				// does not turn sealing off.
				pol, e.stale = old.policy, old.stale
				r.log().Warn("pipe: policy fetch failed, using the cached one", "domain", domain, "err", ferr)
			default:
				r.log().Warn("pipe: policy fetch failed", "domain", domain, "err", ferr)
			}
		}
	}
	e.policy = pol

	// DANE, if a Line listener is published and the zone is signed.
	danePins, note, daneErr := r.danePins(ctx, domain)
	if daneErr != nil && pol != nil && r.Pinned[domain] == "" {
		// The domain runs the pipe and its signed zone gave a bad answer.
		// Going on with the policy alone would skip the check of the two
		// against each other, so the mail waits a few minutes.
		r.log().Warn("pipe: DANE lookup failed for a domain with a policy, mail to it waits", "domain", domain, "err", daneErr)
		e.err, e.until = ErrDANEUnavailable, now.Add(5*time.Minute)
		return e, nil
	}
	if unknown && pol == nil {
		switch {
		case errors.Is(daneErr, ErrResolverNotRunning) && errors.Is(err, ErrResolverNotRunning) && r.Pinned[domain] == "":
			// This machine's own resolver is not running, which no one on
			// the network can cause. Holding the mail would hold every
			// reply to a domain this server never met, to people who don't
			// run AliasZero too, so mail with nothing kept goes as before
			// this feature. A kept policy still holds (above).
			r.log().Warn("pipe: the validating resolver is not running, mail to a domain with nothing kept goes as before",
				"domain", domain, "err", err)
			return e, err
		case daneErr != nil && r.Pinned[domain] == "":
			// Neither the TXT record nor the DANE records can be read, so
			// nothing shows that the domain has no internal encryption.
			// Its mail waits. Like any lookup error this is not cached, so
			// the next try asks again.
			r.log().Warn("pipe: the domain's TXT and DANE records can't be checked now, mail to it waits",
				"domain", domain, "txt_err", err, "dane_err", daneErr)
			e.err, e.until = ErrDANEUnavailable, now
			return e, nil
		case len(danePins) > 0:
			// The domain's signed SRV and TLSA records show it runs
			// AliasZero, so an unknown TXT answer (a SERVFAIL, or "no
			// record" that was not validated, as a forger would send) means
			// its keys are unknown, not absent. Its mail waits.
			r.log().Warn("pipe: the domain publishes signed DANE records but its TXT answer is unknown, mail to it waits",
				"domain", domain, "validated", validated, "err", err)
		case err != nil:
			// No signed records and nothing kept: mail goes as before this
			// feature (RFC 8461 section 3.3 for a first contact).
			return e, err
		}
	}

	if replaced != nil && len(danePins) == 0 && r.Pinned[domain] == "" {
		// A kept policy that has not run out is replaced by one with
		// another Line key, and no DANE record vouches for it. As in
		// MTA-STS (RFC 8461 section 3.3) the new policy is taken, so a real
		// key change goes through, but the change rests on the HTTPS
		// certificate of the policy host alone: someone who controls the
		// domain's DNS can get one. The owner is told.
		r.log().Warn("pipe: a kept policy's Line key changed without DANE, the new key is trusted on the HTTPS certificate alone",
			"domain", domain, "old_pin", replaced.LinePin(), "new_pin", pol.LinePin())
		if r.Notify != nil {
			r.Notify(ctx, "pipe-key-change "+domain, "Internal encryption: "+domain+" changed its key",
				domain+" published a new Line key for internal encryption, and this server now seals mail to it with the new key.\n\n"+
					domain+" publishes no DANE record, so the change was checked only by the HTTPS certificate of its policy host. "+
					"If "+domain+" did not change its key, someone may have taken over its DNS. Ask its owner to publish a DNSSEC-signed TLSA record.\n")
		}
	}

	t := Trust{Domain: domain, Note: note, Signed: len(danePins) > 0}
	switch {
	case r.Pinned[domain] != "":
		t.Pin, t.Source = r.Pinned[domain], SourcePinned
	case len(danePins) > 0:
		t.Pin, t.Source = danePins[0], SourceDANE
		if pol != nil && slices.Contains(danePins, pol.LinePin()) {
			t.Pin = pol.LinePin()
		} else if pol != nil {
			// Both sources are checked, DANE by DNSSEC and the policy by its
			// certificate, and they disagree. Hold the mail for a while and
			// look again, never send plain (RFC 7672 section 2.2 delays
			// delivery when DANE can't be met).
			r.log().Warn("pipe: DANE and the policy name different Line keys, mail to the domain waits",
				"domain", domain, "dane_pin", danePins[0], "policy_pin", pol.LinePin())
			// The policy stays cached, so a DNS failure after this does not
			// leave a domain we know about without one. The id is cleared so
			// the next look fetches the policy again, in case the domain
			// changed its keys and DANE was first.
			e.signalID = ""
			e.err, e.until = ErrTrustConflict, now.Add(10*time.Minute)
			return e, nil
		}
	case pol != nil:
		t.Pin, t.Source = pol.LinePin(), SourcePolicy
	}
	if pol != nil {
		if pol.LinePin() == t.Pin {
			t.LineKey = pol.LineKey
			t.PQKey = pol.PQKey
			t.Seal = pol.SealKeyAt(now)
		} else {
			t.Note = joinNote(t.Note, fmt.Sprintf("the policy's line-key (%s) is not the %s pin, its sealing keys are not used", pol.LinePin(), t.Source))
		}
	}
	t.PolicyMissing = pol == nil && (e.signalID != "" || unknown && t.Signed)
	if t.Pin == "" && t.PolicyMissing {
		// RFC 8461 section 3.3: try again no sooner than five minutes.
		e.err, e.until = ErrPolicyUnavailable, now.Add(5*time.Minute)
		return e, nil
	}
	if t.Pin == "" {
		e.err = ErrNotPublished
		if unknown {
			// A "no record" that no validating resolver vouched for is not
			// kept as "no policy", so one forged answer can't keep mail
			// plain once DNS answers again.
			e.until = now
			return e, nil
		}
		ttl := r.NegativeTTL
		if ttl == 0 {
			ttl = time.Hour
		}
		e.until = now.Add(ttl)
		return e, nil
	}
	e.trust = t
	ttl := MaxCache
	if pol != nil && pol.MaxAge < ttl {
		ttl = pol.MaxAge
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if t.Seal != nil && t.Seal.Expires.Before(now.Add(ttl)) {
		ttl = t.Seal.Expires.Sub(now)
	}
	if t.PolicyMissing && ttl > 5*time.Minute {
		// Try the policy again soon (RFC 8461 section 3.3: not before five
		// minutes).
		ttl = 5 * time.Minute
	}
	if pol != nil && e.stale.Before(now.Add(ttl)) {
		// A kept policy is never used past its own max_age.
		ttl = e.stale.Sub(now)
	}
	e.until = now.Add(ttl)
	if unknown && pol == nil {
		// The TXT answer was unknown: it is asked again on the next try, so
		// the mail that waits goes out as soon as DNS answers.
		e.until = now
	}
	return e, nil
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// txtValidator is a DANE resolver that also asks for TXT records and says
// whether the answer was DNSSEC validated. *DNSSEC is one.
type txtValidator interface {
	TXT(ctx context.Context, name string) ([]string, bool, error)
}

// signal returns the id in the domain's _aliaszero TXT record, "" when it
// has none, and whether the answer was validated. Only a validated "no
// record" says the domain has no policy.
func (r *Resolver) signal(ctx context.Context, domain string) (string, bool, error) {
	name := SignalName(domain)
	var txts []string
	var validated bool
	var err error
	v, ok := r.DANE.(txtValidator)
	switch {
	case r.LookupTXT != nil:
		txts, err = r.LookupTXT(ctx, name)
		validated = true
	case ok:
		txts, validated, err = v.TXT(ctx, name)
	default:
		txts, err = net.DefaultResolver.LookupTXT(ctx, name)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return "", validated, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("pipe: TXT lookup for %s: %w", name, err)
	}
	for _, t := range txts {
		if id, ok := ParseSignal(t); ok {
			return id, validated, nil
		}
	}
	return "", validated, nil
}

func (r *Resolver) fetchPolicy(ctx context.Context, domain string) (*Policy, []byte, error) {
	fetch := r.Fetch
	if fetch == nil {
		fetch = FetchPolicy
	}
	b, err := fetch(ctx, domain)
	if err != nil {
		return nil, nil, err
	}
	p, err := ParsePolicy(b)
	if err != nil {
		return nil, nil, err
	}
	if !r.policyFor(p, domain) {
		return nil, nil, fmt.Errorf("pipe: policy at %s is for %s", PolicyHost(domain), p.Domain)
	}
	return p, b, nil
}

// policyFor reports whether p names domain. The fetch went to the domain's
// checked ASCII form, so a policy that names that form is the domain's own.
func (r *Resolver) policyFor(p *Policy, domain string) bool {
	host, _ := mtasts.Host(domain)
	return p.Domain == domain || host != "" && strings.EqualFold(p.Domain, host)
}

// danePins returns the validated pins for the domain's Line listener.
// Anything short of a validated answer gives no pins and a note, never an
// error: DANE is an extra source of trust, and a zone without DNSSEC is
// normal.
func (r *Resolver) danePins(ctx context.Context, domain string) ([]string, string, error) {
	if r.DANE == nil {
		return nil, "", nil
	}
	// The SRV record comes from the same validating resolver and must be
	// secure too (RFC 7672 sections 2.2.1 and 2.2.2): through an insecure
	// SRV answer a forger could name a host in a zone of their own, signed,
	// with a TLSA record for their own key.
	recs, err := r.DANE.SRV(ctx, domain)
	switch {
	case errors.Is(err, ErrInsecure):
		return nil, "", nil
	case err != nil:
		return nil, "DANE SRV lookup failed: " + err.Error(), err
	case len(recs) == 0:
		return nil, "", nil
	}
	var pins []string
	for _, s := range recs {
		if s == nil || s.Target == "." || s.Port == 0 {
			continue
		}
		p, err := r.DANE.Pins(ctx, TLSAName(s.Target, int(s.Port)))
		switch {
		case errors.Is(err, ErrInsecure):
			return nil, "", nil
		case err != nil:
			return nil, "DANE lookup failed: " + err.Error(), err
		}
		for _, x := range p {
			if !slices.Contains(pins, x) {
				pins = append(pins, x)
			}
		}
	}
	return pins, "", nil
}

// policyURL is the address of a domain's policy file. Tests point it at a
// local server.
var policyURL = func(domain string) string { return "https://" + PolicyHost(domain) + PolicyPath }

// FetchPolicy gets https://aliaszero.<domain>/.well-known/aliaszero.txt. As
// RFC 8461 section 3.3 asks of MTA-STS, redirects are not followed, the
// certificate must be valid for the policy host, and only 200 is accepted.
// The policy host is named by the other domain's DNS, so, like the MTA-STS
// and TLS report clients, the fetch connects only to public addresses
// (safenet), and another domain can't point it at our own network.
func FetchPolicy(ctx context.Context, domain string) ([]byte, error) {
	// The domain comes from mail, so it must be a plain host name before
	// it goes into a URL: otherwise it could name another host, a port or
	// a path. A domain that is not one has no policy.
	host, err := mtasts.Host(domain)
	if err != nil {
		return nil, err
	}
	c := safenet.Client(15 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, policyURL(host), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pipe: policy fetch from %s: %s", PolicyHost(domain), resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, MaxPolicySize+1))
}
