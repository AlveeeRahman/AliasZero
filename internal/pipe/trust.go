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
}

// ErrNotPublished means the domain publishes no owner-pipe record and no
// Line pin is set for it by hand.
var ErrNotPublished = errors.New("pipe: domain publishes no _aliaszero TXT record or Line TLSA record")

// Resolver finds and caches the Trust for a domain. The zero value works
// with the system resolver, no DANE and the default HTTPS client.
type Resolver struct {
	// Pinned maps a domain to a pin set by hand. A pin set by hand always
	// wins over DNS and HTTPS.
	Pinned map[string]string
	// LookupTXT and LookupSRV default to net.DefaultResolver.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	LookupSRV func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	// DANE answers TLSA queries with DNSSEC validation. Nil turns DANE off.
	DANE interface {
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

	mu    sync.Mutex
	cache map[string]entry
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
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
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

func (r *Resolver) resolve(ctx context.Context, domain string, old entry, had bool) (entry, error) {
	now := r.now()
	e := entry{}

	// The policy, if the domain signals one.
	sigID, err := r.signal(ctx, domain)
	if err != nil {
		return e, err
	}
	var pol *Policy
	if sigID != "" {
		e.signalID = sigID
		if had && old.policy != nil && old.signalID == sigID && now.Before(old.stale) {
			pol, e.stale = old.policy, old.stale
		} else {
			p, ferr := r.fetchPolicy(ctx, domain)
			switch {
			case ferr == nil:
				pol = p
				e.stale = now.Add(p.MaxAge)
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
	danePins, note := r.danePins(ctx, domain)

	t := Trust{Domain: domain, Note: note}
	switch {
	case r.Pinned[domain] != "":
		t.Pin, t.Source = r.Pinned[domain], SourcePinned
	case len(danePins) > 0:
		t.Pin, t.Source = danePins[0], SourceDANE
		if pol != nil && slices.Contains(danePins, pol.LinePin()) {
			t.Pin = pol.LinePin()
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
	if t.Pin == "" {
		e.err = ErrNotPublished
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
	e.until = now.Add(ttl)
	return e, nil
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// signal returns the id in the domain's _aliaszero TXT record, "" when it
// has none.
func (r *Resolver) signal(ctx context.Context, domain string) (string, error) {
	look := r.LookupTXT
	if look == nil {
		look = net.DefaultResolver.LookupTXT
	}
	txts, err := look(ctx, SignalName(domain))
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("pipe: TXT lookup for %s: %w", SignalName(domain), err)
	}
	for _, t := range txts {
		if id, ok := ParseSignal(t); ok {
			return id, nil
		}
	}
	return "", nil
}

func (r *Resolver) fetchPolicy(ctx context.Context, domain string) (*Policy, error) {
	fetch := r.Fetch
	if fetch == nil {
		fetch = FetchPolicy
	}
	b, err := fetch(ctx, domain)
	if err != nil {
		return nil, err
	}
	p, err := ParsePolicy(b)
	if err != nil {
		return nil, err
	}
	// The fetch went to the domain's checked ASCII form, so a policy that
	// names that form is the domain's own.
	if host, _ := mtasts.Host(domain); p.Domain != domain && (host == "" || !strings.EqualFold(p.Domain, host)) {
		return nil, fmt.Errorf("pipe: policy at %s is for %s", PolicyHost(domain), p.Domain)
	}
	return p, nil
}

// danePins returns the validated pins for the domain's Line listener.
// Anything short of a validated answer gives no pins and a note, never an
// error: DANE is an extra source of trust, and a zone without DNSSEC is
// normal.
func (r *Resolver) danePins(ctx context.Context, domain string) ([]string, string) {
	if r.DANE == nil {
		return nil, ""
	}
	look := r.LookupSRV
	if look == nil {
		look = net.DefaultResolver.LookupSRV
	}
	_, recs, err := look(ctx, srvService, srvProto, domain)
	if err != nil || len(recs) == 0 {
		return nil, ""
	}
	var pins []string
	for _, s := range recs {
		if s == nil || s.Target == "." || s.Port == 0 {
			continue
		}
		p, err := r.DANE.Pins(ctx, TLSAName(s.Target, int(s.Port)))
		switch {
		case errors.Is(err, ErrInsecure):
			return nil, ""
		case err != nil:
			return nil, "DANE lookup failed: " + err.Error()
		}
		for _, x := range p {
			if !slices.Contains(pins, x) {
				pins = append(pins, x)
			}
		}
	}
	return pins, ""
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
