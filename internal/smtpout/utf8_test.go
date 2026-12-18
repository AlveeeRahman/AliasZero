package smtpout

import (
	"strings"
	"testing"
)

// RFC 6531 section 3.4: the client SHOULD NOT give SMTPUTF8 unless the
// message needs it, that is a non-ASCII address in the envelope or
// non-ASCII text in the header section. A non-ASCII body does not count.
func TestSMTPUTF8OnlyWhenTheMessageNeedsIt(t *testing.T) {
	ext := []string{"8BITMIME", "SMTPUTF8"}
	for _, c := range []struct {
		name, from, rcpt, mail string
		want                   bool
	}{
		{"ascii", "reply+t@example.com", "c@mail.example", "Subject: x\r\n\r\nx\r\n", false},
		{"8-bit body only", "reply+t@example.com", "c@mail.example", eightBitMail, false},
		{"non-ascii header", "reply+t@example.com", "c@mail.example", "Subject: caf\xc3\xa9\r\n\r\nx\r\n", true},
		{"non-ascii recipient", "reply+t@example.com", "jörg@mail.example", "Subject: x\r\n\r\nx\r\n", true},
		{"non-ascii sender", "jörg@example.com", "c@mail.example", "Subject: x\r\n\r\nx\r\n", true},
	} {
		srv, err := sendTo(t, ext, c.from, c.rcpt, []byte(c.mail))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := strings.Contains(mailLine(srv), " SMTPUTF8"); got != c.want {
			t.Errorf("%s: SMTPUTF8 in %q is %v, want %v", c.name, mailLine(srv), got, c.want)
		}
	}
}
