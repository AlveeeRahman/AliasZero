package relay

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"regexp"
	"strings"
	"testing"
)

// safeCopies lists the safe copies in the mails sent from n on, by name,
// with the width of their first page.
func safeCopies(t *testing.T, f *fixture, n int) map[string][]string {
	t.Helper()
	width := regexp.MustCompile(`/Width (\d+)`)
	got := map[string][]string{}
	for _, s := range f.sender.out[n:] {
		m, err := mail.ReadMessage(bytes.NewReader(s.raw))
		if err != nil {
			t.Fatal(err)
		}
		_, params, _ := mime.ParseMediaType(m.Header.Get("Content-Type"))
		if params["boundary"] == "" {
			continue
		}
		r := multipart.NewReader(m.Body, params["boundary"])
		for {
			p, err := r.NextPart()
			if err != nil {
				break
			}
			name := p.FileName()
			if !strings.HasSuffix(name, " (safe copy).pdf") {
				continue
			}
			b, _ := io.ReadAll(p) // NextPart decodes quoted-printable only
			if dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), "")); err == nil {
				b = dec
			}
			w := ""
			if m := width.FindSubmatch(b); m != nil {
				w = string(m[1])
			}
			got[strings.TrimSuffix(name, " (safe copy).pdf")] = append(got[strings.TrimSuffix(name, " (safe copy).pdf")], w)
		}
	}
	return got
}

// FS5: a room that answers twice for one document must not shift every
// later answer onto the next document, which may belong to another mail,
// sender or support address. Each answer is bound to its request, and an
// answer for another document fails the room for that mail.
func TestR5RoomAnswersStayWithTheirDocument(t *testing.T) {
	f := newFixture(t)
	roomDouble(t, f, "twice")
	n := len(f.sender.out)
	f.take(t, withFiles("x1", "a1.rtf", `{\rtf1\ansi W=31 EXTRA{\object\objemb x}}`, "a2.rtf", `{\rtf1\ansi W=32{\object\objemb x}}`))
	other := bytes.Replace(withFiles("x2", "b1.rtf", `{\rtf1\ansi W=33{\object\objemb x}}`), []byte("jane@customer.example"), []byte("joe@other.example"), -1)
	f.take(t, other)
	n = len(f.sender.out)
	visits(f, roomTries+2)
	got := safeCopies(t, f, n)
	for name, wrong := range map[string]string{"a2.rtf": "31", "b1.rtf": "32"} {
		for _, w := range got[name] {
			if w == wrong {
				t.Errorf("%s came out as the picture of another document (width %s): %v", name, w, got)
			}
		}
	}
	if len(got["a1.rtf"]) != 0 || len(got["a2.rtf"]) != 0 {
		t.Errorf("a mail whose room answered out of turn still got safe copies: %v", got)
	}
	if ws := got["b1.rtf"]; len(ws) != 1 || ws[0] != "33" {
		t.Errorf("the other mail did not get its own safe copy: %v", got)
	}
}
