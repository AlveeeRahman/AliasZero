package directsend

import (
	"strings"
	"testing"
)

// The address fields carry a Unicode domain in its ASCII form, so the
// message needs no SMTPUTF8 when only the domain is non-ASCII.
func TestUnicodeDomainsInTheHeaderAreWrittenInASCII(t *testing.T) {
	in := "From: Support <support@relay.example>\r\n" +
		"To: Jo <jo@bücher.example>,\r\n bo@straße.example\r\n" +
		"Subject: Grüße\r\n" +
		"\r\n" +
		"body for jo@bücher.example\r\n"
	out := string(asciiDomains([]byte(in)))
	for _, want := range []string{"jo@xn--bcher-kva.example>", " bo@xn--strae-oqa.example\r\n", "Subject: Grüße\r\n", "body for jo@bücher.example"} {
		if !strings.Contains(out, want) {
			t.Fatalf("want %q in:\n%s", want, out)
		}
	}
}

func TestOnlyARealSTSRecordCounts(t *testing.T) {
	for rec, want := range map[string]bool{
		"v=STSv1; id=20261218T0000Z": true,
		"v=STSv1 ;id=1":              true,
		"v=STSv1x; id=1":             false,
		"v=STSv12; id=1":             false,
		"v=spf1 -all":                false,
	} {
		if got := isSTSRecord(rec); got != want {
			t.Errorf("isSTSRecord(%q) = %v, want %v", rec, got, want)
		}
	}
}
