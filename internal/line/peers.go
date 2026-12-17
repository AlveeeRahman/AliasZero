package line

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Peer is another AliasZero instance this one exchanges mail with.
type Peer struct {
	Domain string // its mail domain, lower case
	Pin    string // the pin of its Line key
	PQPin  string // the pin of its ML-DSA-65 key, when its policy publishes one
	Addr   string // host:port of its listener; empty means look it up in DNS
}

// ParsePeers reads ALIASZERO_LINE_PEERS: a comma-separated list of
// domain=pin, each optionally followed by @host:port.
//
//	example.net=sha256/AbC...=,example.org=sha256/XyZ...=@line.example.org:7443
func ParsePeers(s string) (map[string]Peer, error) {
	out := map[string]Peer{}
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		domain, rest, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("line peer %q: want domain=pin", item)
		}
		pin, addr, _ := strings.Cut(rest, "@")
		// A pin ends in "=" padding, so the first "=" splits domain from pin.
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain == "" || strings.ContainsAny(domain, " @/") {
			return nil, fmt.Errorf("line peer %q: bad domain", item)
		}
		if !ValidPin(pin) {
			return nil, fmt.Errorf("line peer %s: pin must be sha256/ and 44 base64 characters, as aliaszero line pin prints it", domain)
		}
		if addr != "" {
			if _, port, err := net.SplitHostPort(addr); err != nil || port == "" {
				return nil, fmt.Errorf("line peer %s: address must be host:port", domain)
			}
		}
		if _, dup := out[domain]; dup {
			return nil, fmt.Errorf("line peer %s is listed twice", domain)
		}
		out[domain] = Peer{Domain: domain, Pin: pin, Addr: addr}
	}
	return out, nil
}

// ParseClients reads ALIASZERO_LINE_CLIENTS: a comma-separated list of
// name=pin. A client is trusted like the inbound Worker: it hands mail to
// its own server.
func ParseClients(s string) (map[string]string, error) {
	out := map[string]string{}
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, pin, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(name) == "" || !ValidPin(pin) {
			return nil, fmt.Errorf("line client %q: want name=pin", item)
		}
		out[pin] = strings.TrimSpace(name)
	}
	return out, nil
}

// SRVService and SRVProto name the DNS record a Line peer publishes:
//
//	_aliaszero-line._udp.example.net. SRV 10 0 7443 line.example.net.
//
// SRV (RFC 2782) is used rather than SVCB (RFC 9460) because RFC 9460
// section 2.4.3 needs a published protocol mapping for every scheme that
// uses SVCB, and Go's resolver looks up SRV but not SVCB.
const (
	SRVService = "aliaszero-line"
	SRVProto   = "udp"
)

// Resolver is the part of net.Resolver that discovery uses.
type Resolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// ErrNotAdvertised means the domain publishes no Line record.
var ErrNotAdvertised = errors.New("line: domain publishes no _aliaszero-line._udp record")

// Discovery looks up and caches where a domain's Line listener is.
type Discovery struct {
	Resolver Resolver
	// TTL is how long an answer is kept. Go's resolver does not report the
	// record's own TTL.
	TTL time.Duration
	Now func() time.Time

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	addr  string
	until time.Time
}

// Lookup returns host:port, ErrNotAdvertised, or a DNS error. A DNS error is
// not cached, so the next message asks again.
func (d *Discovery) Lookup(ctx context.Context, domain string) (string, error) {
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	d.mu.Lock()
	if c, ok := d.cache[domain]; ok && now().Before(c.until) {
		d.mu.Unlock()
		if c.addr == "" {
			return "", ErrNotAdvertised
		}
		return c.addr, nil
	}
	d.mu.Unlock()

	r := d.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	_, recs, err := r.LookupSRV(ctx, SRVService, SRVProto, domain)
	addr := ""
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
	case err != nil:
		return "", fmt.Errorf("line: SRV lookup for %s: %w", domain, err)
	default:
		addr = pickSRV(recs)
	}
	ttl := d.TTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	d.mu.Lock()
	if d.cache == nil {
		d.cache = map[string]cached{}
	}
	d.cache[domain] = cached{addr: addr, until: now().Add(ttl)}
	d.mu.Unlock()
	if addr == "" {
		return "", ErrNotAdvertised
	}
	return addr, nil
}

// pickSRV takes the record with the lowest priority, and among those the
// highest weight. RFC 2782 asks for a weighted random pick; Line peers
// normally publish one record, so the first best one is used. A target of
// "." means the domain says it has no such service.
func pickSRV(recs []*net.SRV) string {
	recs = slices.DeleteFunc(slices.Clone(recs), func(r *net.SRV) bool {
		return r == nil || r.Target == "." || r.Target == "" || r.Port == 0
	})
	if len(recs) == 0 {
		return ""
	}
	slices.SortStableFunc(recs, func(a, b *net.SRV) int {
		if a.Priority != b.Priority {
			return int(a.Priority) - int(b.Priority)
		}
		return int(b.Weight) - int(a.Weight)
	})
	return net.JoinHostPort(strings.TrimSuffix(recs[0].Target, "."), strconv.Itoa(int(recs[0].Port)))
}

// domainOf returns the lower-case domain of an address.
func domainOf(addr string) string {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(addr[i+1:], ">"))
}

// alignedDomain reports whether d is peer or a subdomain of it.
func alignedDomain(d, peer string) bool {
	return d == peer || strings.HasSuffix(d, "."+peer)
}
