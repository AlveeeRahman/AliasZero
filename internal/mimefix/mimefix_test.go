package mimefix

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

func crlf(s string) []byte { return []byte(strings.ReplaceAll(s, "\n", "\r\n")) }

// check fails when b still breaks the rules for a 7-bit server.
func check(t *testing.T, b []byte) {
	t.Helper()
	if needs(b, false) {
		t.Fatalf("still 8-bit or too long:\n%s", b)
	}
}

// body reads the decoded content of a single-part message.
func body(t *testing.T, raw []byte) (string, *mail.Message) {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	r := io.Reader(m.Body)
	switch strings.ToLower(m.Header.Get("Content-Transfer-Encoding")) {
	case "quoted-printable":
		b, _ := io.ReadAll(m.Body)
		d, ok := decode(b, "quoted-printable")
		if !ok {
			t.Fatal("bad quoted-printable")
		}
		return string(d), m
	case "base64":
		b, _ := io.ReadAll(m.Body)
		d, ok := decode(b, "base64")
		if !ok {
			t.Fatal("bad base64")
		}
		return string(d), m
	}
	b, _ := io.ReadAll(r)
	return string(b), m
}

const eightBit = `MIME-Version: 1.0
Subject: Hej
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 8bit

Grüße aus Malmö, café.
`

func TestEightBitTextBecomesQuotedPrintable(t *testing.T) {
	out, changed := Fix(crlf(eightBit), false)
	if !changed {
		t.Fatal("not changed")
	}
	check(t, out)
	got, m := body(t, out)
	if got != "Grüße aus Malmö, café.\r\n" {
		t.Fatalf("body %q", got)
	}
	if v := m.Header["Content-Transfer-Encoding"]; len(v) != 1 || v[0] != "quoted-printable" {
		t.Fatalf("CTE %q", v)
	}
	if m.Header.Get("Subject") != "Hej" || m.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("header changed: %v", m.Header)
	}
}

func TestEightBitServerLeavesItAlone(t *testing.T) {
	in := crlf(eightBit)
	out, changed := Fix(in, true)
	if changed || !bytes.Equal(out, in) {
		t.Fatal("changed for an 8BITMIME server")
	}
}

func TestLongLineIsWrappedEvenWith8BITMIME(t *testing.T) {
	in := crlf("Content-Type: text/html; charset=utf-8\n\n<p>" + strings.Repeat("x", 2500) + "</p>\n")
	out, changed := Fix(in, true)
	if !changed {
		t.Fatal("not changed")
	}
	check(t, out)
	got, m := body(t, out)
	if got != "<p>"+strings.Repeat("x", 2500)+"</p>\r\n" {
		t.Fatal("content changed")
	}
	if m.Header.Get("Mime-Version") != "1.0" {
		t.Fatal("MIME-Version not added")
	}
}

func TestLongBase64LineIsRewrapped(t *testing.T) {
	data := bytes.Repeat([]byte{0, 1, 2, 250}, 500)
	enc := encodeBase64(data)
	one := bytes.ReplaceAll(enc, []byte("\r\n"), nil)
	in := append(crlf("MIME-Version: 1.0\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n"), append(one, "\r\n"...)...)
	out, changed := Fix(in, true)
	if !changed {
		t.Fatal("not changed")
	}
	check(t, out)
	got, _ := body(t, out)
	if got != string(data) {
		t.Fatal("data changed")
	}
}

const mixed = `MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

preamble
--b1
Content-Type: text/plain; charset=iso-8859-1
Content-Transfer-Encoding: 8bit

caf` + "\xe9" + `
--b1
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="a.bin"

` + "\x00\xff\xfe binary" + `
--b1
Content-Type: text/plain

plain ascii
--b1--
epilogue
`

func TestMultipartPartsAreFixedOneByOne(t *testing.T) {
	out, changed := Fix(crlf(mixed), false)
	if !changed {
		t.Fatal("not changed")
	}
	check(t, out)
	m, err := mail.ReadMessage(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	_, params, _ := mime.ParseMediaType(m.Header.Get("Content-Type"))
	mr := multipart.NewReader(m.Body, params["boundary"])
	want := []struct{ cte, body string }{
		{"quoted-printable", "caf\xe9"},
		{"base64", "\x00\xff\xfe binary"},
		{"", "plain ascii"},
	}
	for i, w := range want {
		p, err := mr.NextRawPart()
		if err != nil {
			t.Fatalf("part %d: %v", i, err)
		}
		raw, _ := io.ReadAll(p)
		got, ok := decode(raw, p.Header.Get("Content-Transfer-Encoding"))
		if !ok || p.Header.Get("Content-Transfer-Encoding") != w.cte || string(got) != w.body {
			t.Fatalf("part %d: %q %q", i, p.Header.Get("Content-Transfer-Encoding"), got)
		}
	}
	if _, err := mr.NextRawPart(); err != io.EOF {
		t.Fatalf("extra part: %v", err)
	}
	if !bytes.Contains(out, []byte("preamble")) || !bytes.Contains(out, []byte("epilogue")) {
		t.Fatal("ASCII preamble or epilogue lost")
	}
}

func TestSignedPartsAreNotTouched(t *testing.T) {
	in := crlf(`MIME-Version: 1.0
Content-Type: multipart/signed; protocol="application/pgp-signature"; boundary="s"

--s
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 8bit

signed café
--s
Content-Type: application/pgp-signature

sig
--s--
`)
	out, changed := Fix(in, false)
	if changed || !bytes.Equal(out, in) {
		t.Fatal("a signed message was re-encoded")
	}
}

func TestAttachedMessageIsFixedInside(t *testing.T) {
	in := crlf(`MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="m"

--m
Content-Type: message/rfc822
Content-Transfer-Encoding: 8bit

Subject: inner
Content-Type: text/plain; charset=utf-8

inner café
--m--
`)
	out, changed := Fix(in, false)
	if !changed {
		t.Fatal("not changed")
	}
	check(t, out)
	if !bytes.Contains(out, []byte("Content-Transfer-Encoding: 7bit")) || !bytes.Contains(out, []byte("caf=C3=A9")) {
		t.Fatalf("inner not fixed:\n%s", out)
	}
}

func TestFoldedCTEIsReplaced(t *testing.T) {
	h := setCTE(crlf("Content-Type: text/plain\nContent-Transfer-Encoding:\n 8bit\nX-A: b\n"), "base64")
	if string(h) != "Content-Type: text/plain\r\nX-A: b\r\nContent-Transfer-Encoding: base64\r\n" {
		t.Fatalf("%q", h)
	}
}
