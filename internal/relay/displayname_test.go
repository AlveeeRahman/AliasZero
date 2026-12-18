package relay

import (
	"net/mail"
	"strings"
	"testing"
	"unicode/utf8"
)

// Bidi overrides and other format characters can make a name read as
// something else next to the real-address notice (Unicode TR #36 sections
// 2.4, 2.5 and 2.9.2, and UTS #39). They are dropped, and a long name is cut to 64 runes.
func TestDisplayNameDropsFormatCharactersAndIsCapped(t *testing.T) {
	cases := map[string]struct{ name, want string }{
		"right-to-left override": {"Jane \u202eelpmaxe.knab\u202c", "Jane elpmaxe.knab"},
		"isolates":               {"\u2067Bank\u2069 Support", "Bank Support"},
		"zero width space":       {"Pay\u200bPal", "PayPal"},
		"line separator":         {"Jane\u2028Doe\u2029", "Jane Doe"},
		"tab and newline":        {"Jane\t\r\nDoe", "Jane Doe"},
		"persian zwnj kept":      {"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"},
		"emoji zwj kept":         {"Ana \U0001F469\u200d\U0001F4BB", "Ana \U0001F469\u200d\U0001F4BB"},
		"zwj at an edge dropped": {"\u200dAna\u200d", "Ana"},
		"zwj beside a space":     {"Ana \u200d Bo", "Ana Bo"},
		"two joiners dropped":    {"A\u200d\u200dB", "AB"},
		"zwnj after a space":     {"A \u200cB", "A B"},
		"zwj after a space":      {"A \u200dB", "A B"},
		"zwj before a space":     {"A\u200d B", "A B"},
		"emoji family kept":      {"\U0001F468\u200d\U0001F469\u200d\U0001F467", "\U0001F468\u200d\U0001F469\u200d\U0001F467"},
		"devanagari zwj kept":    {"\u0915\u094d\u200d\u0937", "\u0915\u094d\u200d\u0937"},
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
	// The cut can land right after a joiner. A joiner left at the end of the
	// name joins nothing, so it is dropped.
	cut := strings.Repeat("a", 62) + "\U0001F468\u200d\U0001F469"
	if got := DisplayName(&mail.Address{Name: cut, Address: "jane@customer.example"}); strings.ContainsAny(got, "\u200c\u200d") {
		t.Errorf("cut name ends with a joiner: %q", got)
	}
}

// An address that holds a bidi override or a zero width space is no address
// the owner can trust next to a name, so it is not taken: a From like that is
// refused, a Reply-To or Cc like that is ignored, and no hidden character
// reaches the forward (Unicode TR #36 sections 2.4, 2.5 and 2.9.2).
func TestAddressesWithHiddenCharactersAreNotTaken(t *testing.T) {
	for _, bad := range []string{"jane\u202e@customer.example", "ja\u200bne@customer.example", "jane@cust\u00a0omer.example"} {
		if plainAddress(bad) {
			t.Errorf("%q taken as a plain address", bad)
		}
	}
	f := newFixture(t)
	from := strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>", "From: Jane Doe <jane\u202e@customer.example>", 1)
	if _, err := handleMail(t, f, from); err == nil || len(f.sender.out) != 0 {
		t.Fatalf("From with an override: err %v, sent %d", err, len(f.sender.out))
	}
	f = newFixture(t)
	rt := strings.Replace(customerMail, "To: support@example.com", "To: support@example.com\nReply-To: lpmaxe\u202e@bank.example\nCc: ok@cc.example, pay\u200bpal@cc.example", 1)
	if _, err := handleMail(t, f, rt); err != nil {
		t.Fatal(err)
	}
	raw := string(f.sender.out[0].raw)
	for _, r := range []string{"\u202e", "\u200b", "lpmaxe", "paypal", "pay=E2=80=8B"} {
		if strings.Contains(strings.ToLower(raw), r) {
			t.Errorf("forward carries %q:\n%s", r, raw)
		}
	}
}

// IDNA2008 allows ZWNJ and ZWJ in a domain U-label where the CONTEXTJ rules
// of RFC 5892 appendix A.1 and A.2 hold, as in Persian and Indic names, and
// the IDNA Lookup profile checks them (RFC 5891 section 5). Such a domain is
// taken. A joiner the rules refuse, or one in the local part, is not.
func TestAddressJoinersOnlyInValidIDNDomains(t *testing.T) {
	good := []string{
		"jane@\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645.example", // ZWNJ after a Persian dual-joining letter
		"jane@\u0915\u094d\u200d\u0937.example",                         // ZWJ after a Devanagari virama
	}
	for _, a := range good {
		if !plainAddress(a) {
			t.Errorf("%q refused", a)
		}
	}
	bad := []string{
		"jane@a\u200cb.example",       // ZWNJ between two Latin letters
		"jane@ab\u200d.example",       // ZWJ with no virama before it
		"ja\u200dne@customer.example", // ZWJ in the local part
		"ja\u200cne@\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645.example",
		"jane@\u0645\u06cc\u200c\u062e\u200b.example", // a joiner does not let other hidden runes in
	}
	for _, a := range bad {
		if plainAddress(a) {
			t.Errorf("%q taken as a plain address", a)
		}
	}
}
