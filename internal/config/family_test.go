package config

import (
	"errors"
	"net"
	"strings"
	"testing"
)

// fakeInterfaces makes Load see addrs as this machine's addresses.
func fakeInterfaces(t *testing.T, addrs []net.Addr, err error) {
	t.Helper()
	old := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) { return addrs, err }
	t.Cleanup(func() { interfaceAddrs = old })
}

var testInterfaces = []net.Addr{
	&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
	&net.IPNet{IP: net.ParseIP("192.0.2.25"), Mask: net.CIDRMask(24, 32)},
	&net.IPNet{IP: net.ParseIP("2001:db8::25"), Mask: net.CIDRMask(64, 128)},
}

func TestDirectIPFamilyAndSourceIP(t *testing.T) {
	fakeInterfaces(t, testInterfaces, nil)
	c, err := Load(env(base()))
	if err != nil || c.DirectIPFamily != "" || c.DirectSourceIP != "" {
		t.Fatalf("defaults: %q %q %v", c.DirectIPFamily, c.DirectSourceIP, err)
	}
	for _, ok := range []struct{ family, ip, wantIP string }{
		{"ipv4", "", ""},
		{"IPv6", "2001:db8::25", "2001:db8::25"},
		{"ipv4", "192.0.2.25", "192.0.2.25"},
		{"", "192.0.2.25", "192.0.2.25"},
	} {
		m := base()
		m["ALIASZERO_DIRECT_IP_FAMILY"] = ok.family
		m["ALIASZERO_DIRECT_SOURCE_IP"] = ok.ip
		c, err := Load(env(m))
		if err != nil || c.DirectIPFamily != strings.ToLower(ok.family) || c.DirectSourceIP != ok.wantIP {
			t.Fatalf("%+v: %q %q %v", ok, c.DirectIPFamily, c.DirectSourceIP, err)
		}
	}
	for _, bad := range []struct{ family, ip, socks, send, name string }{
		{"ip4", "", "", "", "ALIASZERO_DIRECT_IP_FAMILY"},
		{"", "mail.example", "", "", "ALIASZERO_DIRECT_SOURCE_IP"},
		{"", "0.0.0.0", "", "", "ALIASZERO_DIRECT_SOURCE_IP"},
		{"ipv6", "192.0.2.25", "", "", "ALIASZERO_DIRECT_SOURCE_IP"},
		{"ipv4", "2001:db8::25", "", "", "ALIASZERO_DIRECT_SOURCE_IP"},
		{"ipv4", "", "10.8.0.1:1080", "", "ALIASZERO_SOCKS5"},
		{"", "192.0.2.25", "10.8.0.1:1080", "", "ALIASZERO_SOCKS5"},
		{"ipv4", "", "", "relay", "ALIASZERO_DIRECT_IP_FAMILY"},
	} {
		m := base()
		m["ALIASZERO_DIRECT_IP_FAMILY"] = bad.family
		m["ALIASZERO_DIRECT_SOURCE_IP"] = bad.ip
		m["ALIASZERO_SOCKS5"] = bad.socks
		if bad.send != "" {
			m["ALIASZERO_SEND"] = bad.send
			m["ALIASZERO_SMTP_HOST"] = "smtp.example.com"
		}
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), bad.name) {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
}

// The source address must be one this machine has, and not loopback,
// which can't reach another mail server. The error says which.
func TestDirectSourceIPMustBeAnAddressOfThisMachine(t *testing.T) {
	fakeInterfaces(t, testInterfaces, nil)
	for _, bad := range []struct{ ip, says string }{
		{"127.0.0.1", "loopback"},
		{"::1", "loopback"},
		{"192.0.2.26", "is not an address of this machine"},
		{"2001:db8::26", "is not an address of this machine"},
	} {
		m := base()
		m["ALIASZERO_DIRECT_SOURCE_IP"] = bad.ip
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_DIRECT_SOURCE_IP") || !strings.Contains(err.Error(), bad.says) {
			t.Fatalf("%s: %v, want an error that says %q", bad.ip, err, bad.says)
		}
	}
	fakeInterfaces(t, nil, errors.New("no netlink"))
	m := base()
	m["ALIASZERO_DIRECT_SOURCE_IP"] = "192.0.2.25"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "could not list") {
		t.Fatalf("listing failed: %v", err)
	}
}
