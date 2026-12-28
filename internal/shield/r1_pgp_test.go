package shield

import (
	"strings"
	"testing"
)

const armour = "-----BEGIN PGP MESSAGE-----\n\nhQEMA1234567890abcdefABCDEF+/\nwcBMAxyz==\n=AbCd\n-----END PGP MESSAGE-----\n"

func pgpMIME(control, payload, head string) string {
	return "Content-Type: multipart/encrypted; boundary=b; protocol=\"application/pgp-encrypted\"\n\nThis is an OpenPGP/MIME encrypted message\n--b\n" +
		"Content-Type: application/pgp-encrypted\nContent-Description: PGP/MIME version identification\n\n" + control + "\n--b\n" +
		"Content-Type: application/octet-stream; name=\"encrypted.asc\"\n" + head + "\n" + payload + "\n--b--\n"
}

// F3: only what RFC 3156 section 4 describes passes untouched. Armour in
// front of a page does not make the page encrypted.
func TestR1FakePGPMIME(t *testing.T) {
	real := pgpMIME("Version: 1\n", armour, "Content-Disposition: inline; filename=\"encrypted.asc\"\n")
	if got, r, err := clean(t, real); err != nil || !strings.Contains(got, "multipart/encrypted") || !strings.Contains(got, "hQEMA1234567890") || len(r.Notes) != 0 {
		t.Errorf("a real encrypted mail was changed: %v %+v %s", err, r.Notes, got)
	}
	page := "<html><body><script>alert('x')</script><img src='http://track.example/p.gif' width=1 height=1></body></html>"
	for name, m := range map[string]string{
		"page after armour":  pgpMIME("Version: 1\n", armour+page, "Content-Disposition: attachment; filename=\"invoice.html\"\n"),
		"page before armour": pgpMIME("Version: 1\n", page+"\n"+armour, ""),
		"wrong version":      pgpMIME("Version: 2\n<b>x</b>\n", armour, ""),
		"no version":         pgpMIME("hello\n", armour, ""),
	} {
		got, _, err := clean(t, m)
		if err != nil {
			t.Fatal(name, err)
		}
		if strings.Contains(got, "multipart/encrypted") || strings.Contains(got, "<script") || strings.Contains(got, "track.example") {
			t.Errorf("%s passed as encrypted: %s", name, got)
		}
	}
}

// F3: S/MIME passes untouched only when its content is a CMS structure.
func TestR1FakeSMIME(t *testing.T) {
	fake := "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\nContent-Transfer-Encoding: 7bit\n\n<html><script>alert(1)</script></html>\n"
	if got, _, _ := clean(t, fake); strings.Contains(got, "<script") {
		t.Errorf("a fake S/MIME part passed: %s", got)
	}
	// A real one is a whole CMS structure (RFC 5652). The start alone, as
	// this test had before round 2, is not enough (see TestR2FakeSMIMEPrefix).
	der := smimeFixture(t, "enveloped-ber.der")
	real := "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n" + b64lines(der)
	if got, r, _ := clean(t, real); !strings.Contains(got, b64lines(der)[:60]) || len(r.Notes) != 0 {
		t.Errorf("a real S/MIME mail was changed: %+v %s", r.Notes, got)
	}
}
