package relay

import (
	"bufio"
	"bytes"
	"mime"
	"net/mail"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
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

// A name whose encoded form would be longer than fold lets one word be is
// split into RFC 2231 section 3 continuations, so it is never cut. That holds
// for a long raw UTF-8 name and for a long ASCII one.
func TestLongFileNamesGoAsRFC2231Continuations(t *testing.T) {
	for label, name := range map[string]string{
		"utf-8": strings.Repeat("\u6587", 400) + ".pdf",
		"ascii": strings.Repeat("a", 1200) + ".pdf",
	} {
		cd := `attachment; filename="` + name + `"`
		src := &Message{Header: textproto.MIMEHeader{"Content-Disposition": {cd}}, Body: []byte("b\r\n")}
		out := Outgoing{To: &mail.Address{Address: "you@mail.example"}}.Build(src)
		h := string(headerBlock(t, out))
		for _, line := range strings.Split(h, "\r\n") {
			if len(line) > 998 {
				t.Fatalf("%s: a header line is %d bytes", label, len(line))
			}
		}
		for i := 0; i < len(h); i++ {
			if h[i] >= 0x80 {
				t.Fatalf("%s: header has a non-ASCII byte", label)
			}
		}
		tp := textproto.NewReader(bufio.NewReader(strings.NewReader(h + "\r\n")))
		mh, err := tp.ReadMIMEHeader()
		if err != nil {
			t.Fatal(err)
		}
		_, params, err := mime.ParseMediaType(mh.Get("Content-Disposition"))
		if err != nil {
			t.Fatalf("%s: %v\n%s", label, err, h)
		}
		if params["filename"] != name {
			t.Errorf("%s: file name came back as %d bytes, want %d\n%s", label, len(params["filename"]), len(name), h)
		}
	}
}

// ParseMediaType drops an RFC 2231 parameter in a charset it does not know,
// so a value that already has one is kept as it came.
func TestExistingRFC2231ParameterIsKept(t *testing.T) {
	for _, eq := range []string{"*=", "* =", "*\t="} {
		cd := `attachment; title="Grüße"; filename` + eq + `iso-8859-1''Gr%FC%DFe.pdf`
		src := &Message{Header: textproto.MIMEHeader{"Content-Disposition": {cd}}, Body: []byte("b\r\n")}
		out := Outgoing{To: &mail.Address{Address: "you@mail.example"}}.Build(src)
		if !strings.Contains(string(headerBlock(t, out)), "iso-8859-1''Gr%FC%DFe.pdf") {
			t.Fatalf("%q: the iso-8859-1 file name was lost:\n%s", eq, out)
		}
	}
}

// Each RFC 2231 part holds whole UTF-8 characters, the boundary of a
// multipart type next to a rewritten name stays byte for byte, and a value
// whose only long word is made of tabs is still split, since fold breaks only
// at spaces.
func TestRFC2231PartsKeepCharactersAndBoundaries(t *testing.T) {
	v := asciiParams("Content-Type", `multipart/mixed; boundary="==b0und=="; name="`+strings.Repeat("\u00e9\u6587", 50)+`"`)
	if !strings.Contains(v, `boundary="==b0und=="`) {
		t.Fatalf("boundary changed: %s", v)
	}
	for _, f := range strings.Split(v, "; ") {
		i := strings.Index(f, "=")
		if !strings.HasPrefix(f, "name*") {
			continue
		}
		part := strings.TrimPrefix(f[i+1:], "utf-8''")
		dec, err := url.PathUnescape(part)
		if err != nil || !utf8.ValidString(dec) {
			t.Errorf("part %q does not decode to whole characters", part)
		}
		if len(f) > 78 {
			t.Errorf("part %q is longer than 78", f)
		}
	}
	tabs := `attachment; filename="` + strings.Repeat("a\t", 600) + `"`
	if got := asciiParams("Content-Disposition", tabs); hasLongWord(got) {
		t.Fatalf("a word of %d bytes is left for fold to cut", len(got))
	}
}

// Any parameter name with a star is left alone, since ParseMediaType drops a
// continuation with a gap, such as filename*0= and filename*2=.
func TestStarredParameterNamesAreKept(t *testing.T) {
	for _, v := range []string{
		`attachment; title="Grüße"; filename*0="a"; filename*2="b"`,
		`attachment; title="Grüße"; foo*bar="x"`,
	} {
		if got := asciiParams("Content-Disposition", v); got != v {
			t.Errorf("%q was rewritten to %q", v, got)
		}
	}
}
