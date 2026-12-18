package config

import (
	"strings"
	"testing"
)

func TestDirectIPFamilyAndSourceIP(t *testing.T) {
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
