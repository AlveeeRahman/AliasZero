package relay

import (
	"errors"
	"net/mail"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// A header or envelope refusal from the sender is final, so the relay turns
// it into a bounce to whoever sent the mail, in every sending mode.
func TestAnAddressRefusalBecomesABounce(t *testing.T) {
	_, herr := smtpout.AddressHeaders([]byte("To: \"unbalanced <jo@bücher.example>\r\n\r\nx\r\n"))
	eerr := smtpout.CheckEnvelope("", "jo@b.example> NOTIFY=SUCCESS")
	for _, c := range []struct {
		err  error
		code string
	}{{herr, "5.6.0"}, {eerr, "5.1.3"}} {
		for _, toOwner := range []bool{false, true} {
			var rej Rejected
			if err := sendFailed("forward", c.err, toOwner); !errors.As(err, &rej) || !strings.Contains(rej.Error(), c.code) {
				t.Errorf("%v (owner %v): got %v, want a bounce with %s", c.err, toOwner, err, c.code)
			}
		}
	}
}

// Go's mail parser drops the quotes of a quoted local part. Written back with
// no display name, the address is quoted again, so the header stays one
// valid address.
func TestFormatAddressQuotesTheLocalPartAgain(t *testing.T) {
	for in, want := range map[string]string{
		"john doe@example.com": `<"john doe"@example.com>`,
		"jo@example.com":       "<jo@example.com>",
	} {
		if got := formatAddress(&mail.Address{Address: in}); got != want {
			t.Errorf("formatAddress(%q) = %q, want %q", in, got, want)
		}
	}
}
