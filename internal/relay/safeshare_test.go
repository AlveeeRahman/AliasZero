package relay

import (
	"context"
	"errors"
	"testing"
)

// A forward's safe copy says which domain the relay proved for the mail, so
// its share of the folder is counted by that domain. Mail that proved none
// says so, and counts toward the part all such mail shares.
func TestSafeCopySaysWhichDomainWasProven(t *testing.T) {
	cases := []struct {
		name, env, from, ar, want, addr string
	}{
		{"dmarc pass", "bounce@mail.esp.example", "jane@shop.customer.example",
			"Authentication-Results: mx.cloudflare.net; dkim=pass header.d=shop.customer.example; spf=pass smtp.mailfrom=mail.esp.example; dmarc=pass header.from=shop.customer.example\n", "customer.example", "jane@shop.customer.example"},
		{"aligned dkim", "bounce@mail.esp.example", "jane@customer.example",
			"Authentication-Results: mx.cloudflare.net; dkim=pass header.d=mail.customer.example; spf=none; dmarc=none\n", "customer.example", "jane@customer.example"},
		{"spf pass only", "jane@env.example", "jane@other.example",
			"Authentication-Results: mx.cloudflare.net; dkim=none; spf=pass smtp.mailfrom=jane@env.example; dmarc=fail header.from=other.example\n", "env.example", "jane@env.example"},
		{"forged envelope", "attacker1@gmail.example", "x@evil.example",
			"Authentication-Results: mx.cloudflare.net; dkim=pass header.d=evil.example; spf=softfail smtp.mailfrom=attacker1@gmail.example; dmarc=pass header.from=evil.example\n", "evil.example", "x@evil.example"},
		{"spf softfail", "attacker1@gmail.example", "attacker1@gmail.example",
			"Authentication-Results: mx.cloudflare.net; dkim=none; spf=softfail smtp.mailfrom=attacker1@gmail.example; dmarc=fail header.from=gmail.example\n", "", ""},
		{"result written by the sender", "jane@gmail.example", "jane@gmail.example",
			"Authentication-Results: other.example; spf=pass smtp.mailfrom=jane@gmail.example; dmarc=pass header.from=gmail.example\n", "", ""},
		{"no results", "a1@made-up-zz91.example", "a1@made-up-zz91.example", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			safe := &fakeSafe{}
			f.relay.cfg.Safe = safe
			f.sender.err = errors.New("smtp dial: connection refused")
			f.relay.Handle(context.Background(), c.env, "support@example.com", mailFrom(c.from, "p1", c.ar))
			if len(safe.saved) != 1 {
				t.Fatalf("%d copies", len(safe.saved))
			}
			if got := safe.saved[0].Proven; got.Domain != c.want || got.Addr != c.addr {
				t.Fatalf("proven %+v, want %q %q", got, c.addr, c.want)
			}
		})
	}
}
