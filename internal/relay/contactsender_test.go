package relay

import (
	"context"
	"strings"
	"testing"
)

// A contact form signs whatever sender the visitor types. A visitor who
// types the owner's private address, or the support address, must not be
// taken for the owner: no owner route, no mail to a third party, and an
// answer in that conversation goes only to the address the mail named.
func TestAContactMessageClaimingTheOwnerIsOrdinaryUnverifiedMail(t *testing.T) {
	contact := func(from, subject string) []byte {
		return []byte(crlf(strings.NewReplacer(
			"From: Jane Doe <jane@customer.example>", "From: Eve <"+from+">",
			"Subject: Question about GlassVGL", "Subject: "+subject,
		).Replace(customerMail)))
	}
	t.Run("owner address with a Subject start", func(t *testing.T) {
		f := newFixture(t)
		res, err := f.relay.Handle(context.Background(), "owner@gmail.example", "support@example.com", contact("owner@gmail.example", "victim@third.example: Invoice"))
		if err != nil || res != Forwarded {
			t.Fatalf("got %v %v, want an ordinary forward", res, err)
		}
		for _, s := range f.sender.out {
			if s.rcpt != "owner@gmail.example" {
				t.Fatalf("mail went to %s", s.rcpt)
			}
		}
	})
	t.Run("support address", func(t *testing.T) {
		f := newFixture(t)
		res, err := f.relay.Handle(context.Background(), "support@example.com", "support@example.com", contact("support@example.com", "Hi"))
		if err != nil || res != Dropped || len(f.sender.out) != 0 {
			t.Fatalf("got %v %v, %d sends", res, err, len(f.sender.out))
		}
	})
	t.Run("owner address, then the owner answers", func(t *testing.T) {
		f := newFixture(t)
		token := f.forwardRaw(t, strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>", "From: Eve <owner@gmail.example>", 1))
		before := len(f.sender.out)
		if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
			t.Fatal(err)
		}
		for _, s := range f.sender.out[before:] {
			if s.rcpt != "owner@gmail.example" {
				t.Fatalf("the answer went to %s", s.rcpt)
			}
		}
	})
}
