package redact

import (
	"strings"
	"testing"
)

// F17: the other ways an address is written in a log line are masked too:
// every character RFC 5322 allows in a local part, %40 for the @, an
// address literal, zero-width characters and RFC 2047 encoded words.
func TestOddAddressFormsAreMasked(t *testing.T) {
	for in, leak := range map[string]string{
		"550 <owner+tag=x@proton.test> unknown":           "owner+tag",
		"rcpt owner%40proton.test refused":                "owner",
		"rcpt owner%40PROTON.test refused":                "owner",
		"to owner@[127.0.0.10] failed":                    "owner",
		"to owner@[IPv6:2001:db8::1] failed":              "owner",
		"from owner\u200b@proton.test":                    "owner",
		"subject =?utf-8?q?owner=40proton.test?= bounced": "owner",
		"subject =?UTF-8?B?b3duZXJAcHJvdG9uLnRlc3Q=?=":    "owner",
		"o'brien.smith@customer.example said":             "brien",
		"a!b#c$d&e{f}g|h~i^j`k@customer.example":          "!b#c",
	} {
		if out := Text(in); strings.Contains(out, leak) {
			t.Errorf("%q -> %q", in, out)
		}
	}
	// Text without an address stays as it was.
	for _, s := range []string{"sending limit reached kind=sent limit=90", "50% done, 3/4 parts", "id=k3j5 ok"} {
		if out := Text(s); out != s {
			t.Errorf("%q -> %q", s, out)
		}
	}
	if out := Text("smtp: 550 <jane.doe@customer.example>"); out != "smtp: 550 <j***@customer.example>" {
		t.Errorf("%q", out)
	}
}
