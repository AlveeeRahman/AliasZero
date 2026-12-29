package relay

import "testing"

// r2-surface 5b: start addresses fold only ASCII letters, in the clients and
// in the relay alike. Unicode folding would turn U+0130 into i and U+212A
// KELVIN SIGN into k, and so write to another mailbox than the one named.
func TestR3StartAddressesFoldOnlyASCII(t *testing.T) {
	for spec, want := range map[string]string{
		"Jane=Example.ORG":    "jane@example.org",
		"\u0130\u0130=x.test": "\u0130\u0130@x.test",
		"\u212aate=x.test":    "\u212aate@x.test",
		"\u017fupport=x.test": "\u017fupport@x.test",
	} {
		got, ok := parseCustomer(spec)
		if !ok || got != want {
			t.Errorf("parseCustomer(%+q) = %+q %v, want %+q", spec, got, ok, want)
		}
	}
	if got := StartAddress("Reply+", "Example.COM", "\u212aate@X.test"); got != "reply+new.\u212aate=x.test@example.com" {
		t.Errorf("StartAddress = %+q", got)
	}
}
