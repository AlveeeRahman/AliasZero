package relay

import (
	"net/mail"
	"strings"
	"testing"
	"unicode/utf8"
)

// Bidi overrides and other format characters can make a name read as
// something else next to the real-address notice (Unicode TR #36 section
// 2.1 and UTS #39). They are dropped, and a long name is cut to 64 runes.
func TestDisplayNameDropsFormatCharactersAndIsCapped(t *testing.T) {
	cases := map[string]struct{ name, want string }{
		"right-to-left override": {"Jane \u202eelpmaxe.knab\u202c", "Jane elpmaxe.knab"},
		"isolates":               {"\u2067Bank\u2069 Support", "Bank Support"},
		"zero width space":       {"Pay\u200bPal", "PayPal"},
		"line separator":         {"Jane\u2028Doe\u2029", "JaneDoe"},
		"encoded override":       {"=?utf-8?q?Jane_=E2=80=AEeod?=", "Jane eod"},
		"plain":                  {"Jane Doe", "Jane Doe"},
		"only format characters": {"\u202e\u200b", "jane@customer.example"},
	}
	for name, c := range cases {
		got := DisplayName(&mail.Address{Name: c.name, Address: "jane@customer.example"})
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	long := strings.Repeat("é", 200)
	if got := DisplayName(&mail.Address{Name: long, Address: "jane@customer.example"}); utf8.RuneCountInString(got) != 64 {
		t.Errorf("long name kept %d runes", utf8.RuneCountInString(got))
	}
}
