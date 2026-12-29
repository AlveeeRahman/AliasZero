package shield

import (
	"strings"
	"testing"
)

// F15: link text written with look-alike dots and letters, such as the
// fullwidth full stop, names the site it looks like (NFKC).
func TestR1LookAlikeLinkText(t *testing.T) {
	for _, text := range []string{"paypal\uff0ecom", "\uff50\uff41\uff59\uff50\uff41\uff4c.com", "paypal\u3002com", "PAYPAL\uff0eCOM"} {
		got, r := page1(t, `<a href="https://evil.example/login">`+text+`</a>`)
		if r.Mislinked != 1 || !strings.Contains(got, "(this link opens evil.example)") {
			t.Errorf("%q: %+v %s", text, r, got)
		}
	}
	// Text and target that name the same site, written either way, are fine.
	for _, in := range []string{`<a href="https://www.paypal.com/x">paypal` + "\uff0e" + `com</a>`, `<a href="https://paypal` + "\uff0e" + `com/">paypal.com</a>`,
		`<a href="https://shop.example.com/">www.example.com</a>`, `<a href="https://example.com/">Example</a>`} {
		if _, r := page1(t, in); r.Mislinked != 0 {
			t.Errorf("%s: %+v", in, r)
		}
	}
}
