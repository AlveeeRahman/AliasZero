package smtpout

import (
	"errors"
	"net/textproto"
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

// RFC 6531 section 3.2: raw UTF-8 in the header needs SMTPUTF8 too. A
// server without it is not sent the mail, and the refusal is 553 5.6.7,
// as for a non-ASCII address. A non-ASCII body alone still goes.
func TestANonASCIIHeaderNeedsSMTPUTF8(t *testing.T) {
	srv, err := sendTo(t, []string{"8BITMIME"}, "reply+t@example.com", "c@mail.example", []byte("Subject: caf\xc3\xa9\r\n\r\nx\r\n"))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 553 || !strings.HasPrefix(te.Msg, "5.6.7 ") {
		t.Fatalf("got %v, want a 553 5.6.7 refusal", err)
	}
	for _, c := range srv.after() {
		if c == "MAIL" {
			t.Fatal("MAIL sent before the refusal")
		}
	}
	if _, err := sendTo(t, []string{"8BITMIME"}, "reply+t@example.com", "c@mail.example", []byte(eightBitMail)); err != nil {
		t.Fatalf("8-bit body only: %v", err)
	}
}
