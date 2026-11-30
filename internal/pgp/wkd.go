package pgp

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// ErrNoKey means the address has no usable key in its Web Key Directory.
var ErrNoKey = errors.New("no usable key published for this address")

// WKD finds a customer's public key in their domain's Web Key Directory.
// The lookup goes to a host the customer's address names, so the client
// refuses private, loopback and link-local addresses, follows redirects
// only to https, reads at most MaxKeySize bytes and gives up after Timeout.
type WKD struct {
	Client  *http.Client
	Timeout time.Duration
	TTL     time.Duration // how long an answer, found or not, is kept
	Now     func() time.Time
	// URLs builds the advanced and direct lookup URLs. Nil uses the
	// draft's URLs. Tests point it at a local server.
	URLs func(local, domain string) (advanced, direct string)

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	key  *Key
	err  error
	when time.Time
}

// NewWKD makes a lookup with a client that only reaches public addresses.
func NewWKD() *WKD {
	return &WKD{Client: SafeClient(), Timeout: 5 * time.Second, TTL: time.Hour, Now: time.Now}
}

// SafeClient is an HTTPS client that refuses to connect to addresses that
// are not public, whatever name points at them, and follows at most three
// redirects, all to https.
func SafeClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: publicOnly}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            d.DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  5 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("redirect away from https")
			}
			return nil
		},
	}
}

// publicOnly runs after the name is resolved, on the address actually
// dialled, so a name that points at 127.0.0.1 or 10.x is still refused.
func publicOnly(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !Public(ap.Addr()) {
		return fmt.Errorf("refusing to connect to %s, it is not a public address", ap.Addr())
	}
	return nil
}

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// Public reports whether a is an ordinary public internet address.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// zbase32 is the Z-Base-32 alphabet of RFC 6189, section 5.1.6.
const zbase32 = "ybndrfg8ejkmcpqxot1uwisza345h769"

func zbase32Encode(b []byte) string {
	var out strings.Builder
	var buf uint32
	bits := 0
	for _, c := range b {
		buf = buf<<8 | uint32(c)
		bits += 8
		for bits >= 5 {
			out.WriteByte(zbase32[(buf>>(bits-5))&31])
			bits -= 5
		}
	}
	if bits > 0 {
		out.WriteByte(zbase32[(buf<<(5-bits))&31])
	}
	return out.String()
}

// Hash is the WKD hash of a local part: SHA-1 of the local part with ASCII
// upper case mapped to lower case, in Z-Base-32.
func Hash(local string) string {
	lower := []byte(local)
	for i, c := range lower {
		if 'A' <= c && c <= 'Z' {
			lower[i] = c + 32
		}
	}
	sum := sha1.Sum(lower)
	return zbase32Encode(sum[:])
}

// URLs returns the advanced and direct lookup URLs for an address.
func URLs(local, domain string) (advanced, direct string) {
	h, l := Hash(local), url.QueryEscape(local)
	advanced = "https://openpgpkey." + domain + "/.well-known/openpgpkey/" + domain + "/hu/" + h + "?l=" + l
	direct = "https://" + domain + "/.well-known/openpgpkey/hu/" + h + "?l=" + l
	return advanced, direct
}

// validDomain accepts plain ASCII host names only. An IP literal, a port or
// anything odd means no lookup.
func validDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	labels := strings.Split(d, ".")
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false // an IP address, not a name
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Lookup finds a usable version 4 key for addr. It returns ErrNoKey when the
// directory has none, and another error when the lookup itself failed. Either
// way the caller sends plain mail.
func (w *WKD) Lookup(ctx context.Context, addr string) (*Key, error) {
	addr = strings.TrimSpace(addr)
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return nil, ErrNoKey
	}
	local, domain := addr[:at], strings.ToLower(addr[at+1:])
	if !validDomain(domain) {
		return nil, ErrNoKey
	}
	now := w.now()
	cacheKey := strings.ToLower(addr)
	w.mu.Lock()
	if c, ok := w.cache[cacheKey]; ok && now.Sub(c.when) < w.ttl() {
		w.mu.Unlock()
		return c.key, c.err
	}
	w.mu.Unlock()

	key, err := w.lookup(ctx, local, domain, addr, now)

	w.mu.Lock()
	if w.cache == nil || len(w.cache) >= 1000 {
		w.cache = map[string]cached{}
	}
	w.cache[cacheKey] = cached{key, err, now}
	w.mu.Unlock()
	return key, err
}

func (w *WKD) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *WKD) ttl() time.Duration {
	if w.TTL > 0 {
		return w.TTL
	}
	return time.Hour
}

func (w *WKD) lookup(ctx context.Context, local, domain, addr string, now time.Time) (*Key, error) {
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	urls := w.URLs
	if urls == nil {
		urls = URLs
	}
	advanced, direct := urls(local, domain)
	data, err := w.get(ctx, advanced)
	// The draft: try the advanced method first, and fall back to the direct
	// method only when the openpgpkey host does not exist. A server that
	// does not answer is not a reason to fall back.
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		data, err = w.get(ctx, direct)
	}
	if err != nil {
		return nil, err
	}
	return pick(data, addr, now)
}

func (w *WKD) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := w.Client
	if client == nil {
		client = SafeClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusUnauthorized:
		return nil, ErrNoKey
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("key directory answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxKeySize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxKeySize {
		return nil, fmt.Errorf("key directory answer is larger than %d bytes", MaxKeySize)
	}
	return data, nil
}

// pick chooses the first version 4 key that can encrypt and carries a user
// ID for exactly addr, and drops every other user ID, as the draft requires.
func pick(data []byte, addr string, now time.Time) (*Key, error) {
	var (
		ring *crypto.KeyRing
		err  error
	)
	if bytes.Contains(data, []byte("-----BEGIN PGP")) {
		var k *crypto.Key
		if k, err = crypto.NewKeyFromArmored(string(data)); err == nil {
			ring, err = crypto.NewKeyRing(k)
		}
	} else {
		ring, err = crypto.NewKeyRingFromBinary(data)
	}
	if err != nil {
		return nil, fmt.Errorf("key directory sent something that is not a key: %w", err)
	}
	for _, k := range ring.GetKeys() {
		if k.IsPrivate() || k.GetVersion() != 4 {
			continue
		}
		e := k.GetEntity()
		for name, id := range e.Identities {
			if id.UserId == nil || !strings.EqualFold(id.UserId.Email, addr) {
				delete(e.Identities, name)
			}
		}
		if len(e.Identities) == 0 {
			continue
		}
		key := &Key{k}
		if key.Usable(now) == nil {
			return key, nil
		}
	}
	return nil, ErrNoKey
}
