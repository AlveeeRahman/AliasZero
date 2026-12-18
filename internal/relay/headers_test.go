package relay

import (
	"bytes"
	"mime"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
)

// headerBlock returns the header of a built message, up to the blank line.
func headerBlock(t *testing.T, out []byte) []byte {
	t.Helper()
	i := bytes.Index(out, []byte("\r\n\r\n"))
	if i < 0 {
		t.Fatalf("no blank line after the header:\n%s", out)
	}
	return out[:i+2]
}

// RFC 6531 section 3.2: a message with raw UTF-8 in its header may not go to
// a server that does not offer SMTPUTF8, and the relay builds the message
// before it knows the server. So the unstructured fields it writes are RFC
// 2047 encoded, and decode back to the same text.
func TestNonASCIIHeaderTextIsEncoded(t *testing.T) {
	out := Outgoing{
		From:    &mail.Address{Name: "Jörg via Support", Address: "reply+t@example.com"},
		To:      &mail.Address{Address: "you@mail.example"},
		Subject: "=?utf-8?q?Caf=C3=A9?= order déjà vu",
		Extra: [][2]string{
			{"X-AliasZero-From", "jörg@customer.example"},
			{"X-AliasZero-PGP", "entschlüsselt"},
		},
	}.Build(&Message{Header: textproto.MIMEHeader{}, Body: []byte("b\r\n")})
	head := headerBlock(t, out)
	for _, c := range head {
		if c >= 0x80 {
			t.Fatalf("raw 8-bit byte in the header:\n%s", head)
		}
	}
	m, err := mail.ReadMessage(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	dec := new(mime.WordDecoder)
	for k, want := range map[string]string{
		"Subject":          "Café order déjà vu",
		"X-AliasZero-From": "jörg@customer.example",
		"X-AliasZero-PGP":  "entschlüsselt",
	} {
		got, err := dec.DecodeHeader(m.Header.Get(k))
		if err != nil || got != want {
			t.Fatalf("%s decodes to %q (%v), want %q", k, got, err, want)
		}
	}
	from, err := m.Header.AddressList("From")
	if err != nil || from[0].Name != "Jörg via Support" || from[0].Address != "reply+t@example.com" {
		t.Fatalf("From reads back as %v (%v)", from, err)
	}
}

// ASCII values, encoded words included, are written byte for byte as before.
func TestASCIIHeaderTextIsUnchanged(t *testing.T) {
	out := Outgoing{
		To:      &mail.Address{Address: "you@mail.example"},
		Subject: "=?utf-8?q?Caf=C3=A9?= order",
		Extra:   [][2]string{{"X-AliasZero-From", "jane@customer.example"}},
	}.Build(&Message{Header: textproto.MIMEHeader{}, Body: []byte("b\r\n")})
	for _, want := range []string{
		"Subject: =?utf-8?q?Caf=C3=A9?= order\r\n",
		"X-AliasZero-From: jane@customer.example\r\n",
	} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

// RFC 2045 section 4: a message with MIME content fields carries
// MIME-Version, also when the source left it out. Exactly one is written.
func TestMIMEVersionComesWithCopiedContentHeaders(t *testing.T) {
	for name, src := range map[string]textproto.MIMEHeader{
		"no MIME-Version": {"Content-Type": {"multipart/alternative; boundary=XX"}},
		"only CTE":        {"Content-Transfer-Encoding": {"8bit"}},
		"has it":          {"Mime-Version": {"1.0"}, "Content-Type": {"multipart/alternative; boundary=XX"}},
	} {
		out := Outgoing{To: &mail.Address{Address: "you@mail.example"}}.Build(&Message{Header: src, Body: []byte("b\r\n")})
		head := strings.ToLower(string(headerBlock(t, out)))
		if n := strings.Count(head, "mime-version: 1.0\r\n"); n != 1 {
			t.Fatalf("%s: %d MIME-Version fields in:\n%s", name, n, head)
		}
	}
}
