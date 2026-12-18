package relay

import (
	"bytes"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
)

// RFC 6531 section 3.2 and RFC 2231: a raw UTF-8 file name in a copied
// content header would make the forward need SMTPUTF8. The relay writes it as
// an RFC 2231 parameter instead, so the header stays ASCII.
func TestUTF8FileNamesAreWrittenAsRFC2231Parameters(t *testing.T) {
	src := &Message{Header: textproto.MIMEHeader{
		"Content-Type":        {`application/pdf; name="Grüße.pdf"`},
		"Content-Disposition": {`attachment; filename="Grüße.pdf"`},
	}, Body: []byte("b\r\n")}
	out := Outgoing{To: &mail.Address{Address: "you@mail.example"}}.Build(src)
	h := headerBlock(t, out)
	for _, c := range h {
		if c >= 0x80 {
			t.Fatalf("header has a non-ASCII byte:\n%s", h)
		}
	}
	for _, want := range []string{
		"filename*=utf-8''Gr%C3%BC%C3%9Fe.pdf",
		"name*=utf-8''Gr%C3%BC%C3%9Fe.pdf",
		"Content-Type: application/pdf",
		"Content-Disposition: attachment",
	} {
		if !bytes.Contains(h, []byte(want)) {
			t.Errorf("header lacks %q:\n%s", want, h)
		}
	}
}

// ASCII parameters are copied byte for byte, as before.
func TestASCIIContentHeadersAreCopiedAsIs(t *testing.T) {
	ct := `multipart/mixed; boundary="==XX=="`
	src := &Message{Header: textproto.MIMEHeader{"Content-Type": {ct}}, Body: []byte("b\r\n")}
	out := Outgoing{To: &mail.Address{Address: "you@mail.example"}}.Build(src)
	if !strings.Contains(string(headerBlock(t, out)), "Content-Type: "+ct+"\r\n") {
		t.Fatalf("Content-Type changed:\n%s", out)
	}
}
