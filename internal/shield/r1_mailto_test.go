package shield

import (
	"strings"
	"testing"
)

func pageWith(t *testing.T, opt Options, in string) (string, *Report) {
	t.Helper()
	c := &cleaner{rep: &Report{}, opt: opt}
	return c.html(in, "message"), c.rep
}

var start = &Start{Prefix: "reply+", Domain: "example.com", As: "support", Ours: []string{"example.com", "example.org"}}

// r1-owner 3: a mail link in customer mail would make the owner's mail app
// write from the owner's own address. It writes to the customer's start
// address instead, so the answer leaves from the support address.
func TestR1MailtoGoesToTheStartAddress(t *testing.T) {
	for in, want := range map[string]string{
		`<a href="mailto:Eve+html@Evil.example?subject=order%201&cc=boss@evil.example&bcc=x@evil.example&body=hi">mail me</a>`: `href="mailto:reply+new.eve+html=evil.example=support@example.com?subject=order%201&amp;body=hi"`,
		`<a href="mailto:jane.doe@customer.example">Jane</a>`:                                                                  `href="mailto:reply+new.jane.doe=customer.example=support@example.com"`,
		`<a href="mailto:?to=jane@customer.example&subject=x">Jane</a>`:                                                        `href="mailto:reply+new.jane=customer.example=support@example.com?subject=x"`,
		`<a href="mailto:jane@customer.example?Subject=Hi">Jane</a>`:                                                           `href="mailto:reply+new.jane=customer.example=support@example.com?subject=Hi"`,
		`<a href="mailto:support@example.com?subject=help">us</a>`:                                                             `href="mailto:support@example.com?subject=help"`,
	} {
		got, _ := pageWith(t, Options{Start: start}, in)
		if !strings.Contains(got, want) {
			t.Errorf("%s:\n got %s\nwant %s", in, got, want)
		}
	}
	// A link that can't be turned into one start address loses its target.
	for _, in := range []string{`<a href="mailto:a@x.example,b@y.example">two</a>`, `<a href="mailto:a@x.example?TO=b@y.example">two</a>`, `<a href="mailto:not-an-address">x</a>`, `<a href="mailto:%22a%20b%22@x.example">q</a>`, `<a href="mailto:">none</a>`} {
		got, r := pageWith(t, Options{Start: start}, in)
		if strings.Contains(got, "mailto:") || !r.Lossy() {
			t.Errorf("%s: %s %+v", in, got, r.Notes)
		}
	}
}

// Without the support domain, as in a check that knows no alias, a mail
// link stays as it was.
func TestR1MailtoWithoutStartUnchanged(t *testing.T) {
	got, r := pageWith(t, Options{}, `<a href="mailto:jane@customer.example?subject=hi">Jane</a>`)
	if !strings.Contains(got, `href="mailto:jane@customer.example?subject=hi"`) || r.Lossy() {
		t.Errorf("%s %+v", got, r.Notes)
	}
}
