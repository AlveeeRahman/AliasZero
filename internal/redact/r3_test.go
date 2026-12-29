package redact

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Round 3: an address with a quoted-printable @, spaces around the @, "at"
// and "dot" written out, the full-width @ as a character reference or in
// percent-encoded UTF-8, a reference encoded twice, or the whole address in
// base64 is masked like a plain one.
func TestR3MoreAddressFormsAreMasked(t *testing.T) {
	for _, in := range []string{
		"rcpt owner=40proton.test refused",
		"to owner @ proton.test failed",
		"to owner@ proton.test failed",
		"to owner @proton.test failed",
		"to owner at proton dot test failed",
		"to owner AT proton DOT test failed",
		"to owner&#65312;proton.test failed",
		"to owner&#xFF20;proton.test failed",
		"to owner%EF%BC%A0proton.test failed",
		"to owner&amp;#64;proton.test failed",
		"to owner&amp;amp;#x40;proton.test failed",
		"auth " + base64.StdEncoding.EncodeToString([]byte("owner@proton.test")) + " refused",
		"auth " + base64.RawURLEncoding.EncodeToString([]byte("<owner@proton.test>")) + " refused",
	} {
		out := Text(in)
		if out == in || strings.Contains(strings.ToLower(out), "owner") || strings.Contains(out, "wner") {
			t.Errorf("%q -> %q", in, out)
		}
	}
}

// Text without an address stays as it was, also with the forms read as an
// address above.
func TestR3TextWithoutAnAddressStays(t *testing.T) {
	for _, s := range []string{"size=40 retries=3", "meet at noon", "look at this dot", "a @ b", "x @ 5 pm", "cost @ 3.50 each",
		"token dGhpcyBpcyBub3QgYW4gYWRkcmVzcw== ok", "&amp;#64; alone", "50% off at shop dot", "aGVsbG8gd29ybGQ="} {
		if out := Text(s); out != s {
			t.Errorf("%q -> %q", s, out)
		}
	}
}

// The point written as a named reference still reads as one.
func TestR3NamedPeriod(t *testing.T) {
	if out := Text("to owner&commat;proton&period;test failed"); strings.Contains(out, "owner") {
		t.Errorf("%q", out)
	}
}

// A base64 word with an address and a password, as SMTP AUTH PLAIN sends
// it, keeps neither.
func TestR3Base64KeepsOnlyTheMaskedAddress(t *testing.T) {
	in := "auth " + base64.StdEncoding.EncodeToString([]byte("\x00owner@proton.test\x00hunter2secret")) + " refused"
	if out := Text(in); strings.Contains(out, "owner") || strings.Contains(out, "hunter2") || !strings.Contains(out, "o***@proton.test") {
		t.Errorf("%q", out)
	}
}
