// Package safenet holds the HTTPS client used for addresses that a
// stranger's DNS chooses: MTA-STS policy hosts (RFC 8461) and TLS report
// endpoints (RFC 8460). Any domain can name any host in those records,
// including 127.0.0.1, a private network or a cloud metadata address, so
// the client connects only to public internet addresses and never follows
// a redirect.
//
// Stalwart builds its MTA-STS and TLS report clients the same way, with
// OutboundPolicy::PublicOnly and Redirects::None
// (crates/common/src/config/smtp/mod.rs). The address check runs on the
// address actually dialled, after the name is resolved, so a public name
// that points at a private address is still refused.
package safenet

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// ErrNotPublic is returned when a connection would go to an address that
// is not on the public internet.
var ErrNotPublic = errors.New("refusing to connect, it is not a public address")

// ErrRedirect is returned when the server answers with a redirect.
var ErrRedirect = errors.New("refusing to follow a redirect")

// notPublic lists special-purpose ranges that netip has no method for and
// that the IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890)
// mark as not globally reachable, or whose use is deprecated.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), // 6to4 relay anycast, RFC 7526
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),     // IETF protocol assignments: Teredo, benchmarking, ORCHID
	netip.MustParsePrefix("2001:db8::/32"), // documentation
	netip.MustParsePrefix("2002::/16"),     // 6to4, which embeds any IPv4 address (RFC 3056, RFC 7526)
	netip.MustParsePrefix("3fff::/20"),     // documentation, RFC 9637
}

// globalUnicast is the only IPv6 space IANA allocates for global unicast
// addresses. Everything outside it is special purpose: ::/8 holds the
// IPv4-compatible form ::a.b.c.d (RFC 4291 section 2.5.5.1) and the
// local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215), 100::/64 discards,
// 5f00::/16 holds SRv6 SIDs (RFC 9602), fec0::/10 was site-local.
var globalUnicast = netip.MustParsePrefix("2000::/3")

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Public reports whether a is an ordinary public internet address. It is
// false for loopback, private (RFC 1918 and fc00::/7), link-local
// (169.254.0.0/16 and fe80::/10, which holds cloud metadata), unspecified,
// multicast, IPv6 outside 2000::/3 and the ranges in notPublic. An IPv6 form
// that embeds an IPv4 address is judged by that address (IPv4-mapped and
// well-known NAT64) or refused (IPv4-compatible, 6to4, Teredo).
func Public(a netip.Addr) bool {
	a = a.Unmap()
	// A NAT64 address (RFC 6052) holds the IPv4 address it reaches in its
	// last four bytes, so an IPv6-only host behind DNS64 can still reach an
	// IPv4-only server. It is judged by that IPv4 address.
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if !a.IsValid() || a.Zone() != "" || a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() ||
		a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if a.Is6() && !globalUnicast.Contains(a) {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// PublicOnly is a net.Dialer Control function that refuses any address
// that is not Public. It runs on the address being dialled.
func PublicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !Public(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrNotPublic, ap.Addr())
	}
	return nil
}

// Client is an HTTPS client that connects only to public addresses, uses
// no proxy (a proxy would be the address dialled, which hides the real
// one), checks certificates and follows no redirect. timeout bounds the
// whole request.
func Client(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: PublicOnly}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            d.DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  timeout,
			MaxResponseHeaderBytes: 16 << 10,
			ForceAttemptHTTP2:      true,
		},
		CheckRedirect: NoRedirect,
	}
}

// NoRedirect is a CheckRedirect function that stops at the first redirect.
func NoRedirect(*http.Request, []*http.Request) error { return ErrRedirect }
