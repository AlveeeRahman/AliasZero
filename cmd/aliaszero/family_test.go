package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/safenet"
)

func addrs(cidrs ...string) func() ([]net.Addr, error) {
	return func() ([]net.Addr, error) {
		var out []net.Addr
		for _, c := range cidrs {
			ip, n, _ := net.ParseCIDR(c)
			n.IP = ip
			out = append(out, n)
		}
		return out, nil
	}
}

// A host with both IPv4 and public IPv6 may send over either, so doctor
// asks for reverse DNS on both or a fixed family.
func TestDoctorWarnsAboutTwoFamilies(t *testing.T) {
	old := localAddrs
	t.Cleanup(func() { localAddrs = old })
	for _, c := range []struct {
		name  string
		cfg   config.Config
		addrs []string
		warn  bool
	}{
		{"both", config.Config{EHLOName: "out.example.com"}, []string{"127.0.0.1/8", "192.0.2.25/24", "2001:db8::25/64", "fe80::1/64"}, true},
		{"family set", config.Config{EHLOName: "out.example.com", DirectIPFamily: "ipv4"}, []string{"192.0.2.25/24", "2001:db8::25/64"}, false},
		{"source set", config.Config{EHLOName: "out.example.com", DirectSourceIP: "192.0.2.25"}, []string{"192.0.2.25/24", "2001:db8::25/64"}, false},
		{"through SOCKS5", config.Config{EHLOName: "out.example.com", SOCKS5: "10.8.0.1:1080"}, []string{"192.0.2.25/24", "2001:db8::25/64"}, false},
		{"ipv4 only", config.Config{EHLOName: "out.example.com"}, []string{"192.0.2.25/24", "fe80::1/64", "fd00::5/64"}, false},
	} {
		localAddrs = addrs(c.addrs...)
		var b strings.Builder
		dualStackCheck(c.cfg, func(level, msg string, a ...any) { fmt.Fprintf(&b, level+" "+msg+"\n", a...) })
		if got := strings.Contains(b.String(), "ALIASZERO_DIRECT_IP_FAMILY"); got != c.warn {
			t.Errorf("%s: warned %v, want %v: %q", c.name, got, c.warn, b.String())
		}
	}
}

// doctor's port 25 test dials the way direct delivery will.
func TestOutDialerKeepsToTheFamily(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dial, err := outDialer(config.Config{DirectIPFamily: "ipv6"})
	if err != nil || dial == nil {
		t.Fatalf("no dialer: %v", err)
	}
	if c, err := dial(ctx, "tcp", ln.Addr().String()); err == nil {
		c.Close()
		t.Fatal("an IPv6-only dial reached an IPv4 address")
	}
	dial, _ = outDialer(config.Config{DirectIPFamily: "ipv4", DirectSourceIP: "127.0.0.2"})
	if c, err := dial(ctx, "tcp", ln.Addr().String()); !errors.Is(err, safenet.ErrNotPublic) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("delivery dialed a loopback address: %v", err)
	}
	dial = familyDialerWith(config.Config{DirectIPFamily: "ipv4", DirectSourceIP: "127.0.0.2"}, nil)
	c, err := dial(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if ip := c.LocalAddr().(*net.TCPAddr).IP.String(); ip != "127.0.0.2" {
		t.Fatalf("left from %s", ip)
	}
}

// An MX that points at the exit server's own network is refused before the
// proxy sees it, and only public addresses are passed on.
func TestSOCKS5GetsOnlyPublicAddresses(t *testing.T) {
	var asked []string
	dial := publicThrough(func(_ context.Context, _, addr string) (net.Conn, error) {
		asked = append(asked, addr)
		return nil, errors.New("stop")
	}, func(_ context.Context, _, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("1.1.1.1")}, nil
	})
	if _, err := dial(context.Background(), "tcp", "mx.example:25"); err == nil {
		t.Fatal("want the proxy's error")
	}
	if len(asked) != 1 || asked[0] != "1.1.1.1:25" {
		t.Fatalf("proxy was asked for %v, want only 1.1.1.1:25", asked)
	}
	only := publicThrough(func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("a private address reached the proxy")
		return nil, nil
	}, func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1")}, nil
	})
	if _, err := only(context.Background(), "tcp", "mx.example:25"); !errors.Is(err, safenet.ErrNotPublic) {
		t.Fatalf("want ErrNotPublic, got %v", err)
	}
}
