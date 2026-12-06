package redact

import (
	"strings"
	"testing"
)

// SMTPUTF8 addresses, IDN domains and quoted local parts in SMTP errors are
// masked like any other address.
func TestUnicodeAndQuotedAddressesAreMasked(t *testing.T) {
	for _, in := range []string{
		"550 5.1.1 <jöhn.doe@customer.example>: unknown user",
		"550 <jane@bücher.example> rejected",
		`550 <"jane doe"@customer.example> rejected`,
	} {
		out := Text(in)
		if strings.Contains(out, "jöhn.doe") || strings.Contains(out, "jane@bücher") || strings.Contains(out, `"jane doe"`) {
			t.Errorf("not masked: %q -> %q", in, out)
		}
	}
}
