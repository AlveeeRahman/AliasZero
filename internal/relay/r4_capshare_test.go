package relay

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// r3-mail C: once the share for new conversations is full, a forger sends
// unsigned follow-ups "from" a real customer with made-up In-Reply-To ids.
// They land in that customer's conversation and used up its quarter of the
// reserve, so the customer's own signed follow-up got 451. Mail that proves
// its From has a quarter of its own, which unproven mail can't touch.
func TestR4ForgedFollowUpsCantUseUpACustomersConversation(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		auth string
	}{
		{"DMARC pass", passFor("customer.example")},
		{"aligned DKIM, no DMARC record", "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example; spf=fail smtp.mailfrom=customer.example; dmarc=none header.from=customer.example\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.relay.cfg.DailySendLimit = 90
			f.relay.cfg.RatePerHour = 0
			f.relay.cfg.DomainRatePerHour = 0
			f.relay.cfg.DMARCFailRatePerHour = 0
			if _, err := f.relay.Handle(ctx, "jane@customer.example", "support@example.com", mailFrom("jane@customer.example", "j0", c.auth)); err != nil {
				t.Fatal(err)
			}
			// New conversations from throwaway domains fill their share.
			for i := 0; i < 80; i++ {
				d := fmt.Sprintf("throwaway%d.example", i%4)
				who := fmt.Sprintf("x%d@%s", i, d)
				if _, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, fmt.Sprintf("n%d", i), passFor(d))); err != nil && !errors.Is(err, ErrQuota) {
					t.Fatalf("%s: %v", who, err)
				}
			}
			// Forged follow-ups as Jane: no signature, SPF fail, DMARC
			// fail, made-up ids. They are forwarded, labelled, until her
			// conversation's quarter for unproven mail is used up.
			forged := "Authentication-Results: mx.cloudflare.net; dkim=none; spf=fail smtp.mailfrom=customer.example; dmarc=fail header.from=customer.example\n"
			for i := 0; i < 6; i++ {
				extra := forged + fmt.Sprintf("In-Reply-To: <made-up-%d@nowhere.example>\n", i)
				if _, err := f.relay.Handle(ctx, "jane@customer.example", "support@example.com", mailFrom("jane@customer.example", fmt.Sprintf("f%d", i), extra)); err != nil && !errors.Is(err, ErrQuota) {
					t.Fatalf("forged %d: %v", i, err)
				}
			}
			// Jane's real follow-up still goes through.
			extra := c.auth + "In-Reply-To: <j0@customer.example>\n"
			if _, err := f.relay.Handle(ctx, "jane@customer.example", "support@example.com", mailFrom("jane@customer.example", "j1", extra)); err != nil {
				t.Fatalf("the customer's own follow-up: %v", err)
			}
			// Her own quarter still holds.
			refused := false
			for i := 2; i < 20; i++ {
				if _, err := f.relay.Handle(ctx, "jane@customer.example", "support@example.com", mailFrom("jane@customer.example", fmt.Sprintf("j%d", i), extra)); errors.Is(err, ErrQuota) {
					refused = true
					break
				} else if err != nil {
					t.Fatal(err)
				}
			}
			if !refused {
				t.Error("one conversation took the whole reserve")
			}
		})
	}
}
