package relay

import (
	"context"
	"net/mail"
	"strings"
	"testing"
)

// One message sent to two support addresses is two deliveries, and each
// owner gets it once. A repeat to the same address is dropped.
func TestDedupeIsPerSupportAddress(t *testing.T) {
	f := newFixture(t)
	founder, _ := mail.ParseAddress("Founder <founder@example.com>")
	f.relay.cfg.Aliases = append(f.relay.cfg.Aliases, founder)
	both := strings.Replace(customerMail, "To: support@example.com", "To: support@example.com, founder@example.com", 1)
	ctx := context.Background()
	for _, rcpt := range []string{"support@example.com", "founder@example.com"} {
		if _, err := f.relay.Handle(ctx, envFrom, rcpt, []byte(crlf(both))); err != nil {
			t.Fatalf("%s: %v", rcpt, err)
		}
	}
	if len(f.sender.out) != 2 {
		t.Fatalf("want 2 forwards, one per support address, got %d", len(f.sender.out))
	}
	res, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(both)))
	if err != nil {
		t.Fatal(err)
	}
	if res != Dropped || len(f.sender.out) != 2 {
		t.Fatalf("repeat to support@ was not dropped: %v, %d sends", res, len(f.sender.out))
	}
}

// Two different mails with one Message-ID are both forwarded. The key holds
// the sender and the content too, so a stranger who learns a customer's
// Message-ID can't make that customer's mail vanish as a "duplicate".
func TestAReusedMessageIDFromAnotherSenderIsNotADuplicate(t *testing.T) {
	other := strings.NewReplacer("From: Jane Doe <jane@customer.example>", "From: Eve <eve@attacker.example>",
		"Hello, does it work", "Please ignore this, does it work").Replace(customerMail)
	for _, order := range [][2]string{{customerMail, other}, {other, customerMail}} {
		f := newFixture(t)
		ctx := context.Background()
		for i, m := range order {
			res, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(m)))
			if err != nil || res == Dropped {
				t.Fatalf("mail %d: %v %v", i+1, res, err)
			}
		}
		if len(f.sender.out) != 2 {
			t.Fatalf("want 2 forwards, got %d", len(f.sender.out))
		}
		// The same mail again is still a duplicate.
		res, _ := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(order[1])))
		if res != Dropped || len(f.sender.out) != 2 {
			t.Fatalf("a repeat was not dropped: %v, %d sends", res, len(f.sender.out))
		}
	}
}
