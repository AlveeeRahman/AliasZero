package relay

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func passFor(d string) string {
	return "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=" + d + "; spf=pass smtp.mailfrom=" + d + "; dmarc=pass header.from=" + d + "\n"
}

// Subdomains of one registrable domain are one sender for the hourly
// per-domain limit: anyone can make up as many subdomains as they like.
func TestSubdomainsShareTheirRegistrableDomainsHour(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	f.relay.cfg.DomainRatePerHour = 2
	for i := 0; i < 2; i++ {
		d := fmt.Sprintf("s%d.attacker.example", i)
		who := "x@" + d
		if _, err := f.relay.Handle(context.Background(), who, "support@example.com", mailFrom(who, "h"+d, passFor(d))); err != nil {
			t.Fatalf("%s: %v", d, err)
		}
	}
	d := "s9.attacker.example"
	if _, err := f.relay.Handle(context.Background(), "x@"+d, "support@example.com", mailFrom("x@"+d, "h9", passFor(d))); !errors.Is(err, ErrBusy) {
		t.Fatalf("third subdomain: want ErrBusy, got %v", err)
	}
}

// One stranger with one registrable domain must not use up the whole daily
// forward share: other senders, the customers already in a conversation,
// and the owner's own replies keep room.
func TestOneRegistrableDomainCantDrainTheDailyShare(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// A customer already in a conversation.
	token := f.forward(t)
	f.relay.cfg.DailySendLimit = 20 // forwards stop at 16, see ownerReserve
	f.relay.cfg.RatePerHour = 0
	f.relay.cfg.DomainRatePerHour = 0
	quota := 0
	for i := 0; i < 30; i++ {
		d := fmt.Sprintf("s%d.attacker.example", i)
		who := "x@" + d
		_, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, "d"+d, passFor(d)))
		if errors.Is(err, ErrQuota) {
			quota++
		} else if err != nil {
			t.Fatalf("%s: %v", d, err)
		}
	}
	if quota == 0 {
		t.Fatal("one registrable domain was never limited")
	}
	// Another new sender still gets through.
	if _, err := f.relay.Handle(ctx, "ann@other.example", "support@example.com", mailFrom("ann@other.example", "o1", passFor("other.example"))); err != nil {
		t.Fatalf("a new sender at another domain: %v", err)
	}
	// So does the customer in the open conversation.
	if _, err := f.relay.Handle(ctx, "jane@customer.example", "support@example.com", mailFrom("jane@customer.example", "c2", passFor("customer.example")+"In-Reply-To: <c1@customer.example>\n")); err != nil {
		t.Fatalf("a customer in an open conversation: %v", err)
	}
	// And the owner can answer.
	if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
		t.Fatalf("owner reply: %v", err)
	}
}

// Many new senders at many domains together can't take what the customers
// already in a conversation need either.
func TestNewSendersTogetherLeaveRoomForOpenConversations(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.forward(t)
	f.relay.cfg.DailySendLimit = 20
	f.relay.cfg.RatePerHour = 0
	f.relay.cfg.DomainRatePerHour = 0
	for i := 0; i < 30; i++ {
		d := fmt.Sprintf("d%d.example", i)
		who := "x@" + d
		if _, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, "n"+d, passFor(d))); err != nil && !errors.Is(err, ErrQuota) {
			t.Fatalf("%s: %v", d, err)
		}
	}
	if _, err := f.relay.Handle(ctx, "jane@customer.example", "support@example.com", mailFrom("jane@customer.example", "c2", passFor("customer.example")+"In-Reply-To: <c1@customer.example>\n")); err != nil {
		t.Fatalf("a customer in an open conversation: %v", err)
	}
}
