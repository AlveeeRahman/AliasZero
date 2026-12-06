package relay

import (
	"net/textproto"
	"strings"
	"testing"
	"unicode/utf8"
)

// The header ends at the first line that is empty once its CR is trimmed, as
// the header reader and the DKIM check see it, so the relayed body is the
// body the signature covers.
func TestTheHeaderEndsWhereTheSignatureSaysItDoes(t *testing.T) {
	for name, raw := range map[string]string{
		"CRLF":     "From: a@x\r\nTo: b@x\r\n\r\nbody\r\n",
		"LF":       "From: a@x\nTo: b@x\n\nbody\n",
		"LF CR LF": "From: a@x\nTo: b@x\n\r\nbody\r\n\r\nlater\r\n",
		"CRLF LF":  "From: a@x\r\nTo: b@x\r\n\nbody\n",
	} {
		m, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := string(m.Body); got[:4] != "body" {
			t.Fatalf("%s: body starts %q", name, got)
		}
		if m.Header.Get("To") != "b@x" || m.Incomplete {
			t.Fatalf("%s: header %v incomplete=%v", name, m.Header, m.Incomplete)
		}
	}
}

// RFC 5322 section 2.1.1: no header line the relay writes passes 998
// characters, however long the ids or words it is given.
func TestNoHeaderLineIsLongerThan998(t *testing.T) {
	long := "<" + strings.Repeat("a", 1100) + "@customer.example>"
	out := Outgoing{
		MessageID:  long,
		InReplyTo:  long,
		References: []string{"<ok@customer.example>", long},
		Subject:    "Re: " + strings.Repeat("é", 700),
	}.Build(&Message{Header: textproto.MIMEHeader{}, Body: []byte("b\r\n")})
	for _, l := range strings.Split(string(out), "\r\n") {
		if len(l) > 998 {
			t.Fatalf("header line of %d characters written: %.40q...", len(l), l)
		}
	}
	if !strings.Contains(string(out), "References: <ok@customer.example>\r\n") {
		t.Fatalf("a short id was dropped too:\n%.300s", out)
	}
	if !utf8.Valid(out) {
		t.Fatal("a long word was cut inside a character")
	}
}
