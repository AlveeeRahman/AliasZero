package mimefix

import (
	"bytes"
	"errors"
	"net/mail"
	"strings"
	"testing"
)

func longestLine(b []byte) int {
	n := 0
	for _, l := range bytes.Split(b, []byte("\r\n")) {
		n = max(n, len(l))
	}
	return n
}

// RFC 5322 section 2.1.1: a header line over 998 characters is folded at
// its spaces, and the field still reads back the same once unfolded.
func TestLongHeaderLineIsFolded(t *testing.T) {
	var ids []string
	for i := range 40 {
		ids = append(ids, "<"+strings.Repeat("r", 30)+string(rune('a'+i%26))+"@customer.example>")
	}
	refs := strings.Join(ids, " ")
	raw := crlf("From: a@example.com\nReferences: " + refs + "\nSubject: x\n\nbody\n")
	if longestLine(raw) <= MaxLine {
		t.Fatal("test header is not long enough")
	}
	out, err := FoldHeader(raw)
	if err != nil {
		t.Fatal(err)
	}
	if n := longestLine(out); n > MaxLine {
		t.Fatalf("line of %d characters left", n)
	}
	m, err := mail.ReadMessage(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(strings.Fields(m.Header.Get("References")), " "); got != refs {
		t.Fatalf("References changed:\n%s", got)
	}
	if m.Header.Get("Subject") != "x" || !bytes.HasSuffix(out, []byte("\r\n\r\nbody\r\n")) {
		t.Fatalf("rest of the message changed:\n%s", out)
	}
}

// A header line with no space to fold at cannot be sent, so it is refused.
func TestUnfoldableHeaderLineIsRefused(t *testing.T) {
	raw := crlf("From: a@example.com\nX-Long: " + strings.Repeat("a", 1200) + "\n\nbody\n")
	if _, err := FoldHeader(raw); !errors.Is(err, ErrLongHeader) {
		t.Fatalf("got %v, want ErrLongHeader", err)
	}
}

// A message whose header lines all fit is returned as it is, also when a
// body line is long (Fix handles the body).
func TestShortHeaderIsUnchanged(t *testing.T) {
	raw := crlf("From: a@example.com\nSubject: hi\n\n" + strings.Repeat("b", 1200) + "\n")
	out, err := FoldHeader(raw)
	if err != nil || !bytes.Equal(out, raw) {
		t.Fatalf("changed (%v):\n%s", err, out)
	}
}
