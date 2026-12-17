package relay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// When the owner's replies hit the daily cap, the owner hears about it
// once, instead of only seeing a temporary error at their mail provider.
func TestTheOwnerIsToldOnceWhenRepliesHitTheDailyLimit(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DailySendLimit = 1
	token := f.forward(t)
	if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	before := len(f.sender.out)
	for i := 2; i <= 4; i++ {
		m := strings.Replace(ownerReply(token), "<CAowner1@mail.gmail.example>", fmt.Sprintf("<CAowner%d@mail.gmail.example>", i), 1)
		if _, err := f.reply(t, token, f.sign(t, m)); !errors.Is(err, ErrQuota) {
			t.Fatalf("reply %d over a cap of 1: want ErrQuota, got %v", i, err)
		}
	}
	notes := f.sender.out[before:]
	if len(notes) != 1 {
		t.Fatalf("want one limit note, got %d sends", len(notes))
	}
	n := notes[0]
	if n.rcpt != "owner@gmail.example" || n.from != "support@example.com" {
		t.Fatalf("note went from %s to %s", n.from, n.rcpt)
	}
	body := strings.ReplaceAll(string(n.raw), "=\r\n", "") // undo quoted-printable soft breaks
	for _, want := range []string{"daily limit for your replies", "Auto-Submitted: auto-generated", "ALIASZERO_DAILY_SEND_LIMIT"} {
		if !strings.Contains(body, want) {
			t.Fatalf("note is missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "reply+") {
		t.Fatalf("note names a reply address:\n%s", body)
	}
}

// The forward cap gets its own note, apart from the reply cap's.
func TestTheOwnerIsToldWhenForwardsHitTheDailyLimit(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DailySendLimit = 1
	f.forward(t)
	before := len(f.sender.out)
	for i := 0; i < 3; i++ {
		m := strings.Replace(crlf(customerMail), "<c1@customer.example>", fmt.Sprintf("<n%d@customer.example>", i), 1)
		if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(m)); !errors.Is(err, ErrQuota) {
			t.Fatalf("forward %d over a cap of 1: want ErrQuota, got %v", i, err)
		}
	}
	notes := f.sender.out[before:]
	if len(notes) != 1 || !strings.Contains(strings.ReplaceAll(string(notes[0].raw), "=\r\n", ""), "forwarding mail to you") {
		t.Fatalf("want one forward limit note, got %d sends", len(notes))
	}
}

// A note that fails to send is not tried again for every held message.
func TestAFailedLimitNoteIsNotRetriedForEveryHeldMessage(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DailySendLimit = 1
	f.forward(t)
	f.sender.err = errors.New("provider down")
	for i := 0; i < 3; i++ {
		m := strings.Replace(crlf(customerMail), "<c1@customer.example>", fmt.Sprintf("<n%d@customer.example>", i), 1)
		_, _ = f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(m))
	}
	n, err := f.relay.store.CountEvents(context.Background(), eventLimitNote, eventSent, f.relay.now().Add(-1<<62))
	if err != nil || n != 1 {
		t.Fatalf("want one counted note attempt, got %d %v", n, err)
	}
}
