package relay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// When the owner's replies hit the daily cap, the owner hears about it
// once, instead of only seeing a temporary error at their mail provider.
func TestTheOwnerIsToldOnceWhenRepliesHitTheDailyLimit(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DailySendLimit = 2 // the forward and one reply
	token := f.forward(t)
	if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	before := len(f.sender.out)
	for i := 2; i <= 4; i++ {
		m := strings.Replace(ownerReply(token), "<CAowner1@mail.gmail.example>", fmt.Sprintf("<CAowner%d@mail.gmail.example>", i), 1)
		if _, err := f.reply(t, token, f.sign(t, m)); !errors.Is(err, ErrQuota) {
			t.Fatalf("reply %d over a cap of 2: want ErrQuota, got %v", i, err)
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

// Forwards that stop at the cap get their own note, apart from the replies'.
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

// Forwards and the owner's replies share one daily total. A mix of the two
// stops at that total, forwards stop early enough to leave the owner room
// to answer, and the owner hears once when their replies are held.
func TestMixedRepliesAndForwardsStopAtTheSharedTotal(t *testing.T) {
	f := newFixture(t)
	const limit = 10 // forwards stop at 8, the owner's sends at 10
	f.relay.cfg.DailySendLimit = limit
	token := f.forward(t)
	sent := 1
	forward := func(i int) error {
		m := strings.Replace(crlf(customerMail), "<c1@customer.example>", fmt.Sprintf("<m%d@customer.example>", i), 1)
		_, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(m))
		return err
	}
	reply := func(i int) error {
		m := strings.Replace(ownerReply(token), "<CAowner1@mail.gmail.example>", fmt.Sprintf("<CAmix%d@mail.gmail.example>", i), 1)
		_, err := f.reply(t, token, f.sign(t, m))
		return err
	}
	// Alternate forwards and replies until forwards are held.
	for i := 0; ; i++ {
		if err := reply(i); err != nil {
			t.Fatalf("reply %d with %d sent: %v", i, sent, err)
		}
		sent++
		err := forward(i)
		if errors.Is(err, ErrQuota) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		sent++
		if sent > limit {
			t.Fatalf("forwards were not held by %d sends", limit)
		}
	}
	if sent != limit-limit/5 {
		t.Fatalf("forwards held after %d sends, want %d", sent, limit-limit/5)
	}
	// The reserve is the owner's: replies go on up to the shared total.
	for i := 100; sent < limit; i++ {
		if err := reply(i); err != nil {
			t.Fatalf("reply in the owner's reserve at %d sent: %v", sent, err)
		}
		sent++
	}
	before := len(f.sender.out)
	for i := 200; i < 203; i++ {
		if err := reply(i); !errors.Is(err, ErrQuota) {
			t.Fatalf("reply past the shared total: want ErrQuota, got %v", err)
		}
		if err := forward(i); !errors.Is(err, ErrQuota) {
			t.Fatalf("forward past the shared total: want ErrQuota, got %v", err)
		}
	}
	notes := f.sender.out[before:]
	if len(notes) != 1 || !strings.Contains(strings.ReplaceAll(string(notes[0].raw), "=\r\n", ""), "forwards and your replies together") {
		t.Fatalf("want one reply limit note after the forward note, got %d sends", len(notes))
	}
	total := 0
	for _, k := range []string{eventSent, eventOwnerSent} {
		n, err := f.relay.store.CountEvents(context.Background(), k, "", f.relay.now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}
	if total != limit {
		t.Fatalf("relay counted %d sends, want exactly the shared total %d", total, limit)
	}
}
