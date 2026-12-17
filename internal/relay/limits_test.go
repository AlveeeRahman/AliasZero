package relay

import (
	"errors"
	"net/textproto"
	"strings"
	"testing"
)

func TestTheHeaderBlockIsBounded(t *testing.T) {
	big := strings.Repeat("X-Junk: a\r\n", MaxHeaderBlock/11+10) + "\r\nbody\r\n"
	if _, err := Parse([]byte(big)); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("Parse: %v", err)
	}
	var rej Rejected
	if err := CheckHeader([]byte(big)); !errors.As(err, &rej) {
		t.Fatalf("CheckHeader: %v", err)
	}
	// No blank line at all in a large message counts too.
	if err := CheckHeader([]byte(strings.Repeat("a", MaxHeaderBlock+10))); !errors.As(err, &rej) {
		t.Fatalf("no header end: %v", err)
	}
	// A large body under a normal header is fine.
	ok := "From: a@example.net\r\nSubject: x\r\n\r\n" + strings.Repeat("b", 3*MaxHeaderBlock)
	if err := CheckHeader([]byte(ok)); err != nil {
		t.Fatalf("large body: %v", err)
	}
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatalf("large body: %v", err)
	}
}

func manyParts(n int, text string) []byte {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString("--b\r\nContent-Type: text/plain\r\n\r\n" + text + "\r\n")
	}
	b.WriteString("--b--\r\n")
	return []byte(b.String())
}

// Millions of tiny parts fit in 25 MiB and cost gigabytes to walk, so the
// walkers stop at MaxParts.
func TestPartWalkersStopAtMaxParts(t *testing.T) {
	h := textproto.MIMEHeader{"Content-Type": {"multipart/mixed; boundary=b"}}
	s := newScrubber([]string{"owner@mail.example"}, "support@example.com")
	if _, err := s.Scrub(h, manyParts(MaxParts+1, "hi owner@mail.example")); !errors.Is(err, errTooManyParts) {
		t.Fatalf("scrub: %v", err)
	}
	s = newScrubber([]string{"owner@mail.example"}, "support@example.com")
	out, err := s.Scrub(h, manyParts(MaxParts, "hi owner@mail.example"))
	if err != nil || strings.Contains(string(out), "owner@mail.example") {
		t.Fatalf("scrub at the limit: %v", err)
	}
	if _, ok := flattenAll(textproto.MIMEHeader{"Content-Type": {"multipart/signed; boundary=b"}}, manyParts(MaxParts+1, "x"), 0); ok {
		t.Fatal("flatten read past MaxParts")
	}
	if _, ok := flattenAll(textproto.MIMEHeader{"Content-Type": {"multipart/signed; boundary=b"}}, manyParts(10, "x"), 0); !ok {
		t.Fatal("flatten of a small message failed")
	}
	n := 0
	if p := textPreview(h, append(manyParts(MaxParts, ""), "--b\r\n\r\nlate text\r\n--b--\r\n"...), 0, &n); p != "" {
		t.Fatalf("preview read past MaxParts: %q", p)
	}
	n = 0
	if p := textPreview(h, manyParts(3, "hello"), 0, &n); !strings.Contains(p, "hello") {
		t.Fatalf("preview: %q", p)
	}
}
