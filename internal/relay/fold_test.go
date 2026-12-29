package relay

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Unicode case folding must not make a look-alike address match a support
// address or an owner: U+017F LONG S folds to s and U+212A KELVIN SIGN to k.
func TestLookAlikeLocalPartsDoNotMatch(t *testing.T) {
	f := newFixture(t)
	for _, rcpt := range []string{"\u017fupport@example.com", "\u017fUPPORT@EXAMPLE.COM"} {
		_, err := f.relay.Handle(context.Background(), envFrom, rcpt, []byte(crlf(customerMail)))
		var rej Rejected
		if !errors.As(err, &rej) || rej.Reason != "unknown recipient" {
			t.Errorf("RCPT %q: got %v, want unknown recipient", rcpt, err)
		}
	}
	g := group{owners: []string{"kate@mail.example"}}
	if g.has("\u212aate@mail.example") {
		t.Error("a Kelvin sign local part counts as the owner")
	}
	if !g.has("KATE@Mail.Example") || !g.has("kate@MAIL.EXAMPLE") {
		t.Error("ASCII case must still match")
	}
	// The domain is compared after IDNA mapping, as DNS resolves it.
	if !sameAddr("kate@b\u00fccher.example", "kate@xn--bcher-kva.example") {
		t.Error("U-label and A-label domains must match")
	}
	if strings.EqualFold("\u017fupport@example.com", "support@example.com") && sameAddr("\u017fupport@example.com", "support@example.com") {
		t.Error("sameAddr folds U+017F")
	}
}
