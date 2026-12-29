package relay

import (
	"context"
	"strings"
	"testing"
)

// A customer's Reply-To that names an owner mailbox, or a look-alike of one,
// must not become the conversation's customer: support's answers would go
// to the owner's private mailbox, or to someone who spells it like one.
func TestAReplyToNamingAnOwnerMailboxIsIgnored(t *testing.T) {
	for _, rt := range []string{
		"owner@gmail.example",
		"OWNER@GMAIL.EXAMPLE",
		"Owner <owner@gmail.example>",
		"\uff4fwner@gmail.example",     // fullwidth o, the same under NFKC
		"\u212aate@\u212amail.example", // Kelvin signs, k under Unicode folding
		"kate@\u212amail.example",
	} {
		t.Run(rt, func(t *testing.T) {
			f := newFixture(t)
			if strings.Contains(rt, "\u212a") {
				f = newFixtureAt(t, "kate@kmail.example", "kmail.example", "s1")
			}
			raw := strings.Replace(customerMail, "To: support@example.com\n", "To: support@example.com\nReply-To: "+rt+"\n", 1)
			token := f.forwardRaw(t, raw)
			th, err := f.relay.store.Thread(context.Background(), token)
			if err != nil {
				t.Fatal(err)
			}
			if th.CustomerAddr != "jane@customer.example" {
				t.Fatalf("Reply-To %q made %q the customer", rt, th.CustomerAddr)
			}
		})
	}
}

// An ordinary Reply-To still wins.
func TestAnOutsideReplyToIsStillTheCustomer(t *testing.T) {
	f := newFixture(t)
	raw := strings.Replace(customerMail, "To: support@example.com\n", "To: support@example.com\nReply-To: jane.work@office.example\n", 1)
	token := f.forwardRaw(t, raw)
	th, err := f.relay.store.Thread(context.Background(), token)
	if err != nil || th.CustomerAddr != "jane.work@office.example" {
		t.Fatalf("customer %q, %v", th.CustomerAddr, err)
	}
}
