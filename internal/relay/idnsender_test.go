package relay

import (
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
)

// A sender on a look-alike domain, one that mixes scripts or is written
// all in letters that look Latin, is shown with its domain in the ASCII
// (A-label) form that the edge checked, the way browsers show such names
// (UTS 39 section 5.2). The owner then can't take it for the Latin domain,
// even when DMARC passed for it. Ordinary names in one script stay as they
// are written.
func TestALookAlikeSenderDomainIsShownInItsASCIIForm(t *testing.T) {
	f := newFixture(t)
	ar := func(from, d string) *Message {
		return &Message{Header: textproto.MIMEHeader{"From": {"Bob Buyer <" + from + ">"},
			"Authentication-Results": {"mx.cloudflare.net; dkim=pass header.d=" + d + "; spf=pass smtp.mailfrom=" + d + "; dmarc=pass header.from=" + d}}}
	}
	for _, c := range []struct{ addr, checked, want, not string }{
		// Cyrillic е (U+0435) among Latin letters.
		{"bob@n\u0435wcust3.test", "xn--nwcust3-7gg.test", "bob@xn--nwcust3-7gg.test", "n\u0435wcust3"},
		// All Cyrillic, every letter one that looks Latin: "аррlе" written
		// with Cyrillic а, р, р and е, and Latin l is mixed too.
		{"x@\u0430\u0440\u0440\u0435.example", "xn--80ak6aa.example", "x@xn--80ak6aa.example", "\u0430\u0440\u0440\u0435"},
		// Greek ο among Latin letters.
		{"x@g\u03bf\u03bfgle.example", "", "@xn--", "g\u03bf\u03bfgle"},
		// Fullwidth letters are the ASCII domain after mapping (UTS 46).
		{"v3@\uff45vil.test", "evil.test", "v3@evil.test", "\uff45"},
		// One script, as written by its own users, stays as it is.
		{"anna@b\u00fccher.example", "xn--bcher-kva.example", "anna@b\u00fccher.example", "xn--"},
		{"ivan@\u043f\u0440\u0438\u043c\u0435\u0440.example", "", "ivan@\u043f\u0440\u0438\u043c\u0435\u0440.example", "xn--"},
		{"taro@\u4f8b\u3048.example", "", "taro@\u4f8b\u3048.example", "xn--"},
		{"jane@customer.example", "customer.example", "jane@customer.example", "xn--"},
	} {
		from := &mail.Address{Name: "Bob Buyer", Address: c.addr}
		checked := c.checked
		if checked == "" {
			checked = asciiDomain(domainOf(c.addr))
		}
		msg := ar(c.addr, checked)
		if dmarcFailed(msg) {
			t.Fatalf("%s: DMARC did not pass in the test mail", c.addr)
		}
		got := f.relay.senderName(from, from, msg, false)
		if !strings.Contains(got, c.want) || strings.Contains(got, c.not) {
			t.Errorf("%s: shown %q, want %q without %q", c.addr, got, c.want, c.not)
		}
	}
}
