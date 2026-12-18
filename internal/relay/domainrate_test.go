package relay

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// mailFrom builds a customer message from addr at a fresh Message-ID.
func mailFrom(addr, id, extra string) []byte {
	m := strings.Replace(crlf(customerMail), "jane@customer.example", addr, 1)
	m = strings.Replace(m, "<c1@customer.example>", "<"+id+"@customer.example>", 1)
	return []byte(crlf(extra) + m)
}

func TestManyAddressesAtOneDomainShareTheDomainLimit(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	f.relay.cfg.DomainRatePerHour = 2
	for i, who := range []string{"a@bulk.example", "b@bulk.example"} {
		if _, err := f.relay.Handle(context.Background(), who, "support@example.com", mailFrom(who, string(rune('a'+i)), "")); err != nil {
			t.Fatalf("%s: %v", who, err)
		}
	}
	// A third made-up address at the same domain is held back for an hour.
	if _, err := f.relay.Handle(context.Background(), "c@bulk.example", "support@example.com", mailFrom("c@bulk.example", "c", "")); !errors.Is(err, ErrBusy) {
		t.Fatalf("third address at one domain: want ErrBusy, got %v", err)
	}
	// Another domain has its own count.
	if _, err := f.relay.Handle(context.Background(), "d@other.example", "support@example.com", mailFrom("d@other.example", "d", "")); err != nil {
		t.Fatalf("other domain: %v", err)
	}
}

func TestDMARCFailMailHasTheLowerDomainLimit(t *testing.T) {
	const fail = "Authentication-Results: mx.cloudflare.net; dkim=none; spf=fail smtp.mailfrom=bulk.example; dmarc=fail (p=none) header.from=bulk.example\n"
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	f.relay.cfg.DomainRatePerHour = 10
	f.relay.cfg.DMARCFailRatePerHour = 1
	if _, err := f.relay.Handle(context.Background(), "a@bulk.example", "support@example.com", mailFrom("a@bulk.example", "a", fail)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(context.Background(), "b@bulk.example", "support@example.com", mailFrom("b@bulk.example", "b", fail)); !errors.Is(err, ErrBusy) {
		t.Fatalf("second DMARC-fail message: want ErrBusy, got %v", err)
	}
	// Mail from the same domain that passes is still under the wider limit.
	if _, err := f.relay.Handle(context.Background(), "c@bulk.example", "support@example.com", mailFrom("c@bulk.example", "c", "")); err != nil {
		t.Fatalf("passing mail from the same domain: %v", err)
	}
}

func TestZeroTurnsTheDomainLimitsOff(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	for i := 0; i < 4; i++ {
		who := string(rune('a'+i)) + "@bulk.example"
		if _, err := f.relay.Handle(context.Background(), who, "support@example.com", mailFrom(who, string(rune('a'+i)), "")); err != nil {
			t.Fatalf("%s: %v", who, err)
		}
	}
}
