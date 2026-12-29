package relay

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// r2-mail N1: a stranger with a few registrable domains fills the share for
// new conversations, then sends follow-ups to its own conversations with
// made-up In-Reply-To ids. Those must not use up the part of the share kept
// for the conversations the owner is having: a customer the owner answered
// still gets through.
func TestR3StrangersOwnThreadsCantEatTheOpenConversationReserve(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	token := f.forward(t)
	out := f.ownerTo(t, token)
	ownerID := header(t, out[len(out)-1].raw).Header.Get("Message-Id")
	f.relay.cfg.DailySendLimit = 90
	f.relay.cfg.RatePerHour = 0
	f.relay.cfg.DomainRatePerHour = 0
	sent := func() int {
		n, _ := f.relay.store.CountEvents(ctx, eventSent, "", f.relay.now().Add(-24*60*60*1e9))
		return n
	}
	// Phase A: new conversations from three made-up registrable domains
	// until the share for new conversations is full.
	for i := 0; i < 80; i++ {
		d := fmt.Sprintf("evil%d.example", i%3)
		who := fmt.Sprintf("x%d@%s", i, d)
		if _, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, fmt.Sprintf("a%d", i), passFor(d))); err != nil && !errors.Is(err, ErrQuota) {
			t.Fatalf("%s: %v", who, err)
		}
	}
	afterA := sent()
	// Phase B: follow-ups in the stranger's own conversations, citing ids
	// nobody sent.
	for i := 0; i < 40; i++ {
		d := fmt.Sprintf("evil%d.example", i%3)
		who := fmt.Sprintf("x%d@%s", i%6, d)
		extra := passFor(d) + fmt.Sprintf("In-Reply-To: <made-up-%d@nowhere.example>\n", i)
		if _, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, fmt.Sprintf("b%d", i), extra)); err != nil && !errors.Is(err, ErrQuota) {
			t.Fatalf("%s: %v", who, err)
		}
	}
	t.Logf("forwards after new conversations %d, after follow-ups %d", afterA, sent())
	// The customer the owner answered writes again, answering the owner.
	extra := passFor("customer.example") + "In-Reply-To: " + ownerID + "\n"
	for i := 0; i < 2; i++ {
		if _, err := f.relay.Handle(ctx, "jane@customer.example", "support@example.com", mailFrom("jane@customer.example", fmt.Sprintf("j%d", i), extra)); err != nil {
			t.Fatalf("the customer the owner answered, message %d: %v", i, err)
		}
	}
	// One conversation can't take the whole reserve either.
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
}
