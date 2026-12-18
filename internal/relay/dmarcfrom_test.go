package relay

import (
	"errors"
	"testing"
)

// A DMARC pass counts only for the domain it checked. Cloudflare's result
// names that domain in header.from (RFC 7489 section 11.2, RFC 9989 section
// 4.4). A pass for another domain says nothing about the From shown to the
// owner, so it is treated as not verified.
func TestDMARCPassCountsOnlyForTheFromDomain(t *testing.T) {
	cases := map[string]struct {
		header, from string
		pass, failed bool
	}{
		"same domain":          {"mx.cloudflare.net; dmarc=pass header.from=customer.example", "a@customer.example", true, false},
		"same, upper case":     {"mx.cloudflare.net; dmarc=pass header.from=Customer.Example", "a@CUSTOMER.example", true, false},
		"other domain":         {"mx.cloudflare.net; dmarc=pass header.from=attacker.example", "a@customer.example", false, true},
		"no header.from":       {"mx.cloudflare.net; dmarc=pass", "a@customer.example", false, true},
		"plain fail":           {"mx.cloudflare.net; dmarc=fail header.from=customer.example", "a@customer.example", false, true},
		"no result":            {"mx.cloudflare.net; spf=pass smtp.mailfrom=customer.example", "a@customer.example", false, false},
		"idn, punycode result": {"mx.cloudflare.net; dmarc=pass header.from=xn--bcher-kva.example", "a@b\u00fccher.example", true, false},
		"idn, other domain":    {"mx.cloudflare.net; dmarc=pass header.from=xn--bcher-kva.example", "a@buecher.example", false, true},
	}
	for name, c := range cases {
		m, err := Parse([]byte("Authentication-Results: " + c.header + "\r\nFrom: " + c.from + "\r\nSubject: x\r\n\r\nhi\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := dmarcPassed(m); got != c.pass {
			t.Errorf("%s: dmarcPassed %v, want %v", name, got, c.pass)
		}
		if got := dmarcFailed(m); got != c.failed {
			t.Errorf("%s: dmarcFailed %v, want %v", name, got, c.failed)
		}
	}
}

// Under hold and refuse, a pass for another domain is no pass for this From,
// so it is held or refused like a fail. A pass that names no domain proves
// nothing either way and is only labelled.
func TestDMARCPolicyTreatsAPassForAnotherDomainAsAFail(t *testing.T) {
	other := "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=attacker.example\n"
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCRefuse
	var rej Rejected
	if _, err := handleMail(t, f, other+customerMail); !errors.As(err, &rej) || len(f.sender.out) != 0 {
		t.Fatalf("refuse: got %v, sent %d", err, len(f.sender.out))
	}
	f = newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCHold
	if res, err := handleMail(t, f, other+customerMail); err != nil || res == Forwarded {
		t.Fatalf("hold: got %v %v", res, err)
	}
	f = newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCRefuse
	same := "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=customer.example\n"
	if res, err := handleMail(t, f, same+customerMail); err != nil || res != Forwarded {
		t.Fatalf("own domain: got %v %v", res, err)
	}
}
