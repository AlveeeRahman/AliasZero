package redact

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzRedact(f *testing.F) {
	f.Add("bob@customer.example")
	f.Add("reply+abcdefghijklmnopqrst@example.com")
	f.Add("smtp: 550 <a@b.cc> unknown")
	f.Add("@")
	f.Add("\xff@customer.example")
	f.Add("é@customer.example")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Text(s)
		// A token shows at most its first four bytes.
		if tok := Token(s); len(tok) > 4+len("…") {
			t.Fatalf("token shown too long: %q", tok)
		}
		if local, domain, ok := strings.Cut(strings.TrimSpace(s), "@"); ok && local != "" {
			out := Email(s)
			// Only the first character of the name and the domain are shown.
			// A byte that is no character comes out as U+FFFD, not as itself.
			first, _ := utf8.DecodeRuneInString(local)
			if out != string(first)+"***@"+domain {
				t.Fatalf("address not masked: %q -> %q", s, out)
			}
		}
	})
}
