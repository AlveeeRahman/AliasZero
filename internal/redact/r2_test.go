package redact

import (
	"strings"
	"testing"
)

// Round 2: an address written with an encoded @, an HTML entity, a
// full-width sign, "(at)" or an escape, or a mail link whose domain is
// percent-encoded too, is masked like a plain one.
func TestR2EncodedAddressFormsAreMasked(t *testing.T) {
	for _, in := range []string{
		"rcpt owner%2540proton.test refused",
		"rcpt owner%252540proton.test refused",
		"to owner&#64;proton.test failed",
		"to owner&#x40;proton.test failed",
		"to owner&commat;proton.test failed",
		"to owner＠proton.test failed",
		"to ｏｗｎｅｒ＠ｐｒｏｔｏｎ．ｔｅｓｔ failed",
		"to owner﹫proton.test failed",
		"to owner(at)proton.test failed",
		"to owner [at] proton [dot] test failed",
		"to owner\\@proton.test failed",
		"link mailto:owner%40proton%2Etest opened",
		"link mailto:%6Fwner%40proton.test opened",
	} {
		out := Text(in)
		if strings.Contains(strings.ToLower(out), "owner") || strings.Contains(out, "ｏｗｎｅｒ") || strings.Contains(out, "wner") {
			t.Errorf("%q -> %q", in, out)
		}
	}
}

// Text without an address stays as it was, also with the signs that are
// read as an @ above.
func TestR2TextWithoutAnAddressStays(t *testing.T) {
	for _, s := range []string{"50%25 done, 100%", "a &amp; b &#64; nothing", "look (at) this", "path\\@x", "ｆｕｌｌ ｗｉｄｔｈ", "rate 3%2540"} {
		if out := Text(s); out != s {
			t.Errorf("%q -> %q", s, out)
		}
	}
}
