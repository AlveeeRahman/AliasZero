package config

import (
	"errors"
	"net"
	"strings"
	"testing"
)

// fakeInterfaces makes CheckDirectSource see addrs as this machine's
// addresses.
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
// which can't reach another mail server. Loopback is wrong on any machine,
// so Load refuses it. Whether this machine has the address is for serve,
// through CheckDirectSource. The error says which.
func TestDirectSourceIPMustBeAnAddressOfThisMachine(t *testing.T) {
	fakeInterfaces(t, testInterfaces, nil)
	for _, ip := range []string{"127.0.0.1", "::1"} {
		m := base()
		m["ALIASZERO_DIRECT_SOURCE_IP"] = ip
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_DIRECT_SOURCE_IP") || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("%s: %v, want an error that says loopback", ip, err)
		}
	}
	for _, ip := range []string{"192.0.2.26", "2001:db8::26"} {
		m := base()
		m["ALIASZERO_DIRECT_SOURCE_IP"] = ip
		c, err := Load(env(m))
		if err != nil {
			t.Fatalf("%s: load: %v", ip, err)
		}
		if err := c.CheckDirectSource(); err == nil || !strings.Contains(err.Error(), "ALIASZERO_DIRECT_SOURCE_IP") || !strings.Contains(err.Error(), "is not an address of this machine") {
			t.Fatalf("%s: %v, want an error that says it is not an address of this machine", ip, err)
		}
	}
	m := base()
	m["ALIASZERO_DIRECT_SOURCE_IP"] = "192.0.2.25"
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckDirectSource(); err != nil {
		t.Fatalf("local address: %v", err)
	}
	if err := (Config{}).CheckDirectSource(); err != nil {
		t.Fatalf("no source address: %v", err)
	}
	fakeInterfaces(t, nil, errors.New("no netlink"))
	if err := c.CheckDirectSource(); err == nil || !strings.Contains(err.Error(), "could not list") {
		t.Fatalf("listing failed: %v", err)
	}
}

// Only serve binds the source address, so admin commands run on another
// machine, or before the interface is up, must still load the settings.
// Serve checks the address with CheckDirectSource and refuses to start.
func TestDirectSourceIPNotOnThisMachineStillLoads(t *testing.T) {
	fakeInterfaces(t, testInterfaces, nil)
	m := base()
	m["ALIASZERO_DIRECT_SOURCE_IP"] = "192.0.2.26"
	c, err := Load(env(m))
	if err != nil || c.DirectSourceIP != "192.0.2.26" {
		t.Fatalf("load: %q %v", c.DirectSourceIP, err)
	}
	if err := c.CheckDirectSource(); err == nil {
		t.Fatal("CheckDirectSource accepted an address this machine does not have, so serve would start and every bind would fail")
	}
}
