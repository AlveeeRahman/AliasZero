package directsend

import (
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

func asciiHeaders(t *testing.T, in string) string {
	t.Helper()
	out, err := smtpout.AddressHeaders([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// The address fields carry a Unicode domain in its ASCII form, so the
// message needs no SMTPUTF8 when only the domain is non-ASCII.
func TestUnicodeDomainsInTheHeaderAreWrittenInASCII(t *testing.T) {
	in := "From: Support <support@relay.example>\r\n" +
		"To: Jo <jo@bücher.example>,\r\n bo@straße.example\r\n" +
		"Subject: Grüße\r\n" +
		"\r\n" +
		"body for jo@bücher.example\r\n"
	out := asciiHeaders(t, in)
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

// An '@' inside a quoted display name or a comment is text, not an address.
func TestQuotedTextAndCommentsKeepTheirDomains(t *testing.T) {
	in := "To: \"jo@bücher\" <jo@bücher.example> (bo@straße),\r\n \"a \\\"q@ü\" <b@ü.example>\r\n\r\nx\r\n"
	out := asciiHeaders(t, in)
	for _, want := range []string{`"jo@bücher" <jo@xn--bcher-kva.example>`, "(bo@straße)", `"a \"q@ü" <b@xn--tda.example>`} {
		if !strings.Contains(out, want) {
			t.Fatalf("want %q in:\n%s", want, out)
		}
	}
}

// The ASCII form is longer, so it is written before folding and no header
// line ends up longer than 998 octets.
func TestALongAddressLineStaysWithinTheLineLimit(t *testing.T) {
	var to strings.Builder
	to.WriteString("To: ")
	for i := 0; i < 60; i++ {
		if i > 0 {
			to.WriteString(", ")
		}
		to.WriteString("jo@bücher.example")
	}
	s := &Sender{HelloName: "relay.example"}
	out, err := s.prepare("a@relay.example", []byte("From: a@relay.example\r\n"+to.String()+"\r\nSubject: x\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(out), "\r\n") {
		if len(line) > 998 {
			t.Fatalf("line of %d octets", len(line))
		}
	}
	if !strings.Contains(string(out), "jo@xn--bcher-kva.example") || strings.Contains(string(out), "bücher") {
		t.Fatalf("domains not written in ASCII")
	}
}
