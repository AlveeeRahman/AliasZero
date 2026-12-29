package relay

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// r2-mail N4: reply tokens are ASCII. A token spelled with U+212A KELVIN
// SIGN for k, or any other letter that Unicode folding maps to ASCII, is an
// unknown conversation, not the real one.
func TestR3ANonASCIITokenIsAnUnknownConversation(t *testing.T) {
	f := newFixture(t)
	token := "kkkkksssss234567abcd"
	if err := f.relay.store.CreateThread(context.Background(), store.Thread{Token: token, Alias: "Example Support <support@example.com>", CustomerName: "Jane", CustomerAddr: "jane@customer.example"}); err != nil {
		t.Fatal(err)
	}
	for _, fake := range []string{
		strings.Replace(token, "k", "\u212a", 1),
		strings.Replace(token, "s", "\u017f", 1),
	} {
		if fake == token {
			continue
		}
		// The owner's mail written to the look-alike address is told the
		// conversation is unknown. Since 2.2.3 (final-fwd row 6) the sender
		// is checked first, so mail written to the real token and delivered
		// to the look-alike fails the signed-recipient check instead.
		_, err := f.relay.Handle(context.Background(), envFrom, "reply+"+fake+"@example.com", f.sign(t, ownerReply(fake)))
		var rej Rejected
		if !errors.As(err, &rej) || rej.Reason != "unknown or expired conversation" {
			t.Errorf("token %q: want the unknown-conversation refusal, got %v", fake, err)
		}
		_, err = f.relay.Handle(context.Background(), envFrom, "reply+"+fake+"@example.com", f.sign(t, ownerReply(token)))
		if !errors.As(err, &rej) || rej.Reason != notOwner {
			t.Errorf("token %q, mail written to the real token: want the stranger's refusal, got %v", fake, err)
		}
		if _, err := f.relay.store.Thread(context.Background(), fake); err == nil {
			t.Errorf("the store found the conversation for %q", fake)
		}
	}
}
