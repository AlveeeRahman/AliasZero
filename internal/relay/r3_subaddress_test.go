package relay

import (
	"context"
	"strings"
	"testing"
)

// r2-mail N3: a sub-address of an owner mailbox (RFC 5233, "owner+tag@")
// delivers to the owner's private mailbox, so in a Reply-To or Cc it must
// not become the customer either.
func TestR3ASubaddressOfAnOwnerMailboxIsAnOwnerMailbox(t *testing.T) {
	for _, rt := range []string{
		"owner+x@gmail.example",
		"Owner+Support@GMAIL.example",
		"owner+@gmail.example",
		"\uff4fwner+x@gmail.example",
	} {
		t.Run(rt, func(t *testing.T) {
			f := newFixture(t)
			raw := strings.Replace(customerMail, "To: support@example.com\n", "To: support@example.com\nReply-To: "+rt+"\n", 1)
			token := f.forwardRaw(t, raw)
			th, err := f.relay.store.Thread(context.Background(), token)
			if err != nil {
				t.Fatal(err)
			}
			if th.CustomerAddr != "jane@customer.example" {
				t.Fatalf("Reply-To %q made %q the customer", rt, th.CustomerAddr)
			}
			if !f.relay.privateLookAlike(rt) {
				t.Fatalf("%q is not seen as an owner mailbox, so a Cc of it would be kept", rt)
			}
		})
	}
	// Another mailbox whose local part only starts like the owner's is a
	// customer.
	f := newFixture(t)
	for _, a := range []string{"owners@gmail.example", "owner-x@gmail.example", "owner+x@other.example"} {
		if f.relay.privateLookAlike(a) {
			t.Errorf("%q counted as an owner mailbox", a)
		}
	}
}
