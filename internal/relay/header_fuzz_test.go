package relay

import (
	"bytes"
	"net/mail"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// To search for new inputs:
// go test ./internal/relay -run '^$' -fuzz FuzzBuildHeader -fuzztime 60s

// FuzzBuildHeader writes an outgoing header from values a sender controls:
// the Subject, a display name, an extra header and the content headers of
// the source. Whatever they hold, the header must stay one block of CRLF
// lines of at most 998 octets, no value may start a header of its own, and
// the body must follow unchanged.
func FuzzBuildHeader(f *testing.F) {
	f.Add("hi", "Jane", "x", "Content-Type: text/plain\r\n\r\nbody")
	f.Add("a\r\nBcc: evil@example.net", "J\r\nX: y", "v\nw", "Content-Type: multipart/mixed;\r\n boundary=\"b\"\r\n\r\n--b--")
	f.Add(strings.Repeat("w", 2000), strings.Repeat("é", 300), strings.Repeat("x ", 900), "Content-Transfer-Encoding: base64\r\n\r\nQUJD")
	f.Add("=?utf-8?q?=0D=0ABcc:_x?=", "\x00", "\t", "\r\n\r\n")
	f.Fuzz(func(t *testing.T, subject, name, extra, src string) {
		msg, err := Parse([]byte(src))
		if err != nil {
			return
		}
		o := Outgoing{
			From:    &mail.Address{Name: name, Address: "support@example.com"},
			To:      &mail.Address{Address: "jane@customer.example"},
			Subject: subject, Date: time.Unix(1_800_000_000, 0), MessageID: "<1@example.com>",
			Extra: [][2]string{{"X-AliasZero-Note", extra}},
		}
		out := o.Build(msg)
		end := bytes.Index(out, []byte("\r\n\r\n"))
		if end < 0 {
			t.Fatal("no end of header")
		}
		if !bytes.Equal(out[end+4:], msg.Body) {
			t.Fatal("body changed")
		}
		head := string(out[:end+2])
		names := map[string]int{}
		for _, line := range strings.SplitAfter(head, "\r\n") {
			if line == "" {
				continue
			}
			l := strings.TrimSuffix(line, "\r\n")
			if strings.ContainsAny(l, "\r\n") {
				t.Fatalf("bare CR or LF in %q", l)
			}
			if len(l) > 998 {
				t.Fatalf("line of %d octets", len(l))
			}
			if l[0] == ' ' || l[0] == '\t' {
				continue
			}
			k, _, ok := strings.Cut(l, ":")
			if !ok {
				t.Fatalf("line %q is neither a field nor a fold", l)
			}
			names[k]++
		}
		for _, k := range []string{"From", "To", "Bcc", "Cc"} {
			if names[k] > 1 || (k == "Bcc" && names[k] > 0) {
				t.Fatalf("%s appears %d times:\n%s", k, names[k], head)
			}
		}
	})
}

// FuzzWords checks that a value the scrubber decodes and writes back keeps
// its text, so a rewrite can't change what it does not mean to change.
func FuzzWords(f *testing.F) {
	f.Add("Jane Doe")
	f.Add("Jöran Ünal <a@b.example>")
	f.Add("x\ty")
	f.Add(strings.Repeat("é", 200))
	f.Fuzz(func(t *testing.T, v string) {
		if !utf8.ValidString(v) || strings.Contains(v, "=?") || strings.ContainsAny(v, "\r\n") {
			return
		}
		enc := encodeWords(v)
		if strings.ContainsAny(enc, "\r\n") {
			t.Fatalf("encoded %q holds a line break: %q", v, enc)
		}
		if got := decodeWords(enc); got != v {
			t.Fatalf("%q encoded as %q decodes to %q", v, enc, got)
		}
	})
}

func FuzzHTTPSLinks(f *testing.F) {
	f.Add("<https://example.com/u>, <mailto:a@b.example>")
	f.Add("<https://a b>, <HTTPS://x.example/>")
	f.Add("<https://" + strings.Repeat("a", 1000) + ">")
	f.Fuzz(func(t *testing.T, v string) {
		out := httpsLinks(v)
		if out == "" {
			return
		}
		for _, p := range strings.Split(out, ", ") {
			u := strings.TrimSuffix(strings.TrimPrefix(p, "<"), ">")
			if !strings.EqualFold(u[:8], "https://") || len(u) > maxWord || strings.ContainsAny(u, " <>\"\r\n") {
				t.Fatalf("kept %q from %q", p, v)
			}
		}
	})
}
