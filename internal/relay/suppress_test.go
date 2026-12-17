package relay

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

func bounce(to ...string) DeliveryEvent {
	return DeliveryEvent{Kind: EventBounced, Permanent: true, From: "Example Support <support@example.com>", To: to, Detail: "mailbox does not exist"}
}

func TestBounceStopsRepliesAndTellsTheOwner(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	before := len(f.sender.out)
	ctx := context.Background()

	if err := f.relay.HandleDeliveryEvent(ctx, "msg_1", bounce("jane@customer.example")); err != nil {
		t.Fatal(err)
	}
	if s, err := f.relay.store.Suppressed(ctx, "Jane@Customer.example"); err != nil || s.Reason != store.SuppressBounced {
		t.Fatalf("suppressed %+v %v", s, err)
	}
	if len(f.sender.out) != before+1 {
		t.Fatalf("want one note, sent %d", len(f.sender.out)-before)
	}
	note := f.sender.out[len(f.sender.out)-1]
	if note.rcpt != "owner@gmail.example" || note.from != "support@example.com" {
		t.Fatalf("note envelope %s -> %s", note.from, note.rcpt)
	}
	m := header(t, note.raw)
	if m.Header.Get("Auto-Submitted") != "auto-generated" || !strings.Contains(m.Header.Get("Subject"), "jane@customer.example") {
		t.Fatalf("note header %v", m.Header)
	}

	// The same event again changes nothing and sends no second note.
	if err := f.relay.HandleDeliveryEvent(ctx, "msg_1", bounce("jane@customer.example")); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before+1 {
		t.Fatal("a repeated event sent another note")
	}

	_, err := f.relay.Handle(ctx, envFrom, "reply+"+token+"@example.com", f.sign(t, ownerReply(token)))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "stopped sending") || strings.Contains(rej.Reason, "jane@") {
		t.Fatalf("reply to a stopped address: %v", err)
	}
	if len(f.sender.out) != before+1 {
		t.Fatal("a reply went to a stopped address")
	}

	// Mail from the customer still reaches the owner.
	if _, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(strings.Replace(customerMail, "<c1@", "<c2@", 1)))); err != nil {
		t.Fatal(err)
	}
	if got := f.sender.out[len(f.sender.out)-1].rcpt; got != "owner@gmail.example" {
		t.Fatalf("forward went to %s", got)
	}

	if ok, err := f.relay.store.Unsuppress(ctx, "jane@customer.example"); !ok || err != nil {
		t.Fatalf("unsuppress %v %v", ok, err)
	}
	if res, err := f.relay.Handle(ctx, envFrom, "reply+"+token+"@example.com", f.sign(t, ownerReply(token))); err != nil || res != Replied {
		t.Fatalf("reply after unsuppress: %v %v", res, err)
	}
}

func TestComplaintStopsStarts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	ev := DeliveryEvent{Kind: EventComplained, Permanent: true, From: "support@example.com", To: []string{"dan@dan.example"}}
	if err := f.relay.HandleDeliveryEvent(ctx, "msg_2", ev); err != nil {
		t.Fatal(err)
	}
	if s, err := f.relay.store.Suppressed(ctx, "dan@dan.example"); err != nil || s.Reason != store.SuppressComplained {
		t.Fatalf("suppressed %+v %v", s, err)
	}
	n := len(f.sender.out)
	to := StartAddress("reply+", "example.com", "dan@dan.example")
	_, err := f.relay.Handle(ctx, envFrom, to, f.sign(t, ownerStartMail(to)))
	var rej Rejected
	if !errors.As(err, &rej) || len(f.sender.out) != n {
		t.Fatalf("start to a stopped address: %v", err)
	}
}

func TestOwnerBounceIsOnlyLogged(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.relay.HandleDeliveryEvent(ctx, "msg_3", bounce("Owner@Gmail.example")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.store.Suppressed(ctx, "owner@gmail.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("owner mailbox was stopped: %v", err)
	}
	if len(f.sender.out) != 0 {
		t.Fatal("a note went out for the owner's own bounce")
	}
}

func TestEventsForOtherMailAndTemporaryOnesStopNothing(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	other := bounce("jane@customer.example")
	other.From = "news@other.example"
	delayed := DeliveryEvent{Kind: EventDelayed, From: "support@example.com", To: []string{"jane@customer.example"}}
	ignored := DeliveryEvent{From: "support@example.com", To: []string{"jane@customer.example"}, Permanent: true}
	for i, ev := range []DeliveryEvent{other, delayed, ignored} {
		if err := f.relay.HandleDeliveryEvent(ctx, "msg_x"+strconv.Itoa(i), ev); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.relay.store.Suppressed(ctx, "jane@customer.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("address stopped: %v", err)
	}
	if len(f.sender.out) != 0 {
		t.Fatal("a note went out")
	}
}

func TestBounceNotesAreCapped(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for i := 0; i < bounceNoteDailyLimit+5; i++ {
		addr := "c" + strconv.Itoa(i) + "@customer.example"
		if err := f.relay.HandleDeliveryEvent(ctx, "msg_c"+strconv.Itoa(i), bounce(addr)); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.sender.out) != bounceNoteDailyLimit {
		t.Fatalf("sent %d notes, want %d", len(f.sender.out), bounceNoteDailyLimit)
	}
	list, err := f.relay.store.ListSuppressed(ctx)
	if err != nil || len(list) != bounceNoteDailyLimit+5 {
		t.Fatalf("stopped %d %v", len(list), err)
	}
}
