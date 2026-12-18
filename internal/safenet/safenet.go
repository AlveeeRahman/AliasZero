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

// notPublic lists special-purpose ranges that netip has no method for
// (RFC 6890 and its IPv4 and IPv6 registries).
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Public reports whether a is an ordinary public internet address. It is
// false for loopback, private (RFC 1918 and fc00::/7), link-local
// (169.254.0.0/16 and fe80::/10, which holds cloud metadata), unspecified,
// multicast and the ranges in notPublic.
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
