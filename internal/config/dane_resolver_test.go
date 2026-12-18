package config

import (
	"strings"
	"testing"
)

// RFC 7672 section 2.1.1 (quoting RFC 4035 section 4.9.3): the AD bit is
// only trusted from a validating resolver reached over a secure path, in
// practice one on the same machine. Another address needs an explicit opt-in.
func TestDANEResolverMustBeLoopback(t *testing.T) {
	for _, r := range []string{"127.0.0.1:53", "127.0.0.53:53", "[::1]:53", "localhost:53"} {
		m := base()
		m["ALIASZERO_DANE_RESOLVER"] = r
		if c, err := Load(env(m)); err != nil || c.DANEResolver != r {
			t.Errorf("%s: %q %v", r, c.DANEResolver, err)
		}
	}
	for _, r := range []string{"192.0.2.53:53", "[2001:db8::53]:53", "dns.example:53"} {
		m := base()
		m["ALIASZERO_DANE_RESOLVER"] = r
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_DANE_RESOLVER") {
			t.Errorf("%s was taken: %v", r, err)
		}
		m["ALIASZERO_DANE_RESOLVER_REMOTE"] = "on"
		if c, err := Load(env(m)); err != nil || c.DANEResolver != r {
			t.Errorf("%s with the opt-in: %q %v", r, c.DANEResolver, err)
		}
	}
	m := base()
	m["ALIASZERO_DANE_RESOLVER"] = "192.0.2.53:53"
	m["ALIASZERO_DANE_RESOLVER_REMOTE"] = "maybe"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_DANE_RESOLVER_REMOTE") {
		t.Errorf("a bad opt-in value was taken: %v", err)
	}
}

// The pipe resolver's AD bit decides Line pins for internal encryption design A
// (internal/pipe/dane.go), so it gets the same rule as the DANE resolver.
func TestPipeResolverMustBeLoopback(t *testing.T) {
	for _, r := range []string{"127.0.0.1:53", "127.0.0.53:53", "[::1]:53", "localhost:53"} {
		m := base()
		m["ALIASZERO_PIPE_RESOLVER"] = r
		if c, err := Load(env(m)); err != nil || c.PipeResolver != r {
			t.Errorf("%s: %q %v", r, c.PipeResolver, err)
		}
	}
	for _, r := range []string{"192.0.2.53:53", "[2001:db8::53]:53", "dns.example:53"} {
		m := base()
		m["ALIASZERO_PIPE_RESOLVER"] = r
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_PIPE_RESOLVER") {
			t.Errorf("%s was taken: %v", r, err)
		}
		m["ALIASZERO_PIPE_RESOLVER_REMOTE"] = "on"
		if c, err := Load(env(m)); err != nil || c.PipeResolver != r {
			t.Errorf("%s with the opt-in: %q %v", r, c.PipeResolver, err)
		}
	}
	m := base()
	m["ALIASZERO_PIPE_RESOLVER"] = "192.0.2.53:53"
	m["ALIASZERO_PIPE_RESOLVER_REMOTE"] = "maybe"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_PIPE_RESOLVER_REMOTE") {
		t.Errorf("a bad opt-in value was taken: %v", err)
	}
}
