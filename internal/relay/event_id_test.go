package relay

import (
	"context"
	"errors"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// SendGrid's events carry no From. AliasZero's own id, which the service
// echoes back, or the Message-ID names the reply, and so its conversation
// and support address.
func TestAnEventWithoutFromIsFoundByItsMessageID(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	token := f.forward(t)
	if _, err := f.relay.Handle(ctx, envFrom, "reply+"+token+"@example.com", f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	reply := f.sender.out[len(f.sender.out)-1]
	id := header(t, reply.raw).Header.Get("Message-Id")
	if id == "" {
		t.Fatal("the reply has no Message-ID")
	}
	before := len(f.sender.out)

	// An id the relay never sent stops nothing.
	unknown := DeliveryEvent{Kind: EventBounced, Permanent: true, To: []string{"jane@customer.example"}, MessageID: "<nobody@example.com>"}
	if err := f.relay.HandleDeliveryEvent(ctx, "sendgrid:1", unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.store.Suppressed(ctx, "jane@customer.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unknown message stopped the address: %v", err)
	}

	ev := DeliveryEvent{Kind: EventBounced, Permanent: true, To: []string{"jane@customer.example"}, MessageID: id}
	if err := f.relay.HandleDeliveryEvent(ctx, "sendgrid:2", ev); err != nil {
		t.Fatal(err)
	}
	if s, err := f.relay.store.Suppressed(ctx, "jane@customer.example"); err != nil || s.Reason != store.SuppressBounced {
		t.Fatalf("suppressed %+v %v", s, err)
	}
	if len(f.sender.out) != before+1 || f.sender.out[before].from != "support@example.com" {
		t.Fatal("want one note from the support address")
	}
}

// An owner's own mailbox is never stopped, but the event is listed in
// aliaszero failures, as a delivery report on it is.
func TestAnEventOnTheOwnersMailboxIsListed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.relay.HandleDeliveryEvent(ctx, "postmark:1", bounce("owner@gmail.example")); err != nil {
		t.Fatal(err)
	}
	fl, err := f.relay.store.ListFailures(ctx, 10)
	if err != nil || len(fl) != 1 || fl[0].Kind != FailedForward || fl[0].Rcpt != "owner@gmail.example" {
		t.Fatalf("failures %+v %v", fl, err)
	}
	if _, err := f.relay.store.Suppressed(ctx, "owner@gmail.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the owner's mailbox was stopped")
	}
}
