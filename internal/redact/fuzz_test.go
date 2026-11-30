package redact

import (
	"strings"
	"testing"
)

func FuzzRedact(f *testing.F) {
	f.Add("bob@customer.example")
	f.Add("reply+abcdefghijklmnopqrst@example.com")
	f.Add("smtp: 550 <a@b.cc> unknown")
	f.Add("@")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Text(s)
		// A token shows at most its first four bytes.
		if tok := Token(s); len(tok) > 4+len("…") {
			t.Fatalf("token shown too long: %q", tok)
		}
		if local, _, ok := strings.Cut(strings.TrimSpace(s), "@"); ok && local != "" {
			out := Email(s)
			if !strings.HasPrefix(out, local[:1]) || !strings.Contains(out, "***@") {
				t.Fatalf("address not masked: %q -> %q", s, out)
			}
		}
	})
}
