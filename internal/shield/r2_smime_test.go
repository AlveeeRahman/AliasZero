package shield

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func smimeFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/smime/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func b64lines(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var o strings.Builder
	for len(s) > 76 {
		o.WriteString(s[:76] + "\n")
		s = s[76:]
	}
	return o.String() + s + "\n"
}

// cmsHead is what the attacker put in front: a SEQUENCE with an indefinite
// length and the EnvelopedData type, and then no real structure.
var cmsHead = []byte("\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03\xa0\x80\x30\x80")

// N1: a CMS-looking start is not CMS. A page, a PDF or an HTA behind it
// must not reach the owner as it came.
func TestR2FakeSMIMEPrefix(t *testing.T) {
	page := "<html><body><h1>Invoice</h1><script>alert('R2S')</script><img src=http://track.example/p.gif width=1></body></html>"
	hta := "<html><head><HTA:APPLICATION id=x/><script language=VBScript>CreateObject(\"WScript.Shell\").Run \"calc\"</script></head></html>"
	pdf := "%PDF-1.4\n1 0 obj\n<</Type/Catalog/OpenAction 4 0 R>>\nendobj\n4 0 obj\n<</S/JavaScript/JS(app.alert\\(1\\))>>\nendobj\n%%EOF\n"
	for name, data := range map[string]string{"invoice.html": page, "invoice.hta": hta, "invoice.pdf": pdf} {
		payload := b64lines(append(append([]byte{}, cmsHead...), data...))
		part := "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"" + name + "\"\nContent-Disposition: attachment; filename=\"" + name + "\"\nContent-Transfer-Encoding: base64\n\n" + payload
		whole := "From: a@example.com\n" + part
		mixed := "From: a@example.com\nContent-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nsee attached\n--B\n" + part + "--B--\n"
		for kind, m := range map[string]string{"whole": whole, "part": mixed} {
			got, r, err := clean(t, m)
			if err != nil {
				t.Fatal(name, kind, err)
			}
			if strings.Contains(got, "pkcs7-mime") || name != "invoice.pdf" && strings.Contains(got, payload[:60]) {
				t.Errorf("%s as %s passed as S/MIME: %+v", name, kind, r.Notes)
			}
			if r.Active == 0 && len(r.Withheld()) == 0 && !r.Lossy() {
				t.Errorf("%s as %s: nothing was done: %+v", name, kind, r)
			}
		}
	}
}

// N1, no false positive: real S/MIME, as OpenSSL writes it in DER and in BER
// with indefinite lengths, passes with its bytes unchanged, under the
// standard name.
func TestR2RealSMIME(t *testing.T) {
	for _, f := range []string{"enveloped.der", "enveloped-ber.der", "authenveloped.der"} {
		der := smimeFixture(t, f)
		m := "From: a@example.com\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"invoice.html\"\nContent-Disposition: attachment; filename=\"invoice.html\"\nContent-Transfer-Encoding: base64\n\n" + b64lines(der)
		got, r, err := clean(t, m)
		if err != nil || len(r.Notes) != 0 {
			t.Fatalf("%s: %v %+v", f, err, r.Notes)
		}
		if !strings.Contains(got, "application/pkcs7-mime") || !strings.Contains(got, "smime.p7m") || strings.Contains(got, "invoice.html") {
			t.Errorf("%s: %s", f, got)
		}
		if !strings.Contains(strings.ReplaceAll(got, "\r\n", ""), base64.StdEncoding.EncodeToString(der)) {
			t.Errorf("%s: the encrypted bytes changed", f)
		}
		// One byte more, or one less, is no longer one CMS structure.
		for _, bad := range [][]byte{append(append([]byte{}, der...), '<'), der[:len(der)-1]} {
			got, _, _ := clean(t, "From: a@example.com\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\nContent-Transfer-Encoding: base64\n\n"+b64lines(bad))
			if strings.Contains(got, "pkcs7-mime") {
				t.Errorf("%s with %d bytes passed as S/MIME", f, len(bad))
			}
		}
	}
}

// N1: signed data (opaque signing) is cleaned like the mail it holds. A
// harmless one keeps its signature; one with a lying link loses it.
func TestR2OpaqueSigned(t *testing.T) {
	for _, f := range []string{"signed.der", "signed-ber.der"} {
		der := smimeFixture(t, f)
		got, r, err := clean(t, "From: a@example.com\nContent-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n"+b64lines(der))
		if err != nil || len(r.Notes) != 0 || !strings.Contains(got, "signed-data") || !strings.Contains(strings.ReplaceAll(got, "\r\n", ""), base64.StdEncoding.EncodeToString(der)) {
			t.Errorf("%s: a harmless signed mail was changed: %v %+v %s", f, err, r.Notes, got)
		}
	}
	der := smimeFixture(t, "signed-lie.der")
	m := "From: a@example.com\nContent-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n" + b64lines(der)
	got, r, err := cleanStart(t, m)
	if err != nil {
		t.Fatal(err)
	}
	got = strings.ReplaceAll(got, "=\r\n", "")
	if strings.Contains(got, "pkcs7-mime") || !strings.Contains(got, "this link opens evil.example") || strings.Contains(got, "mailto:eve@evil.example") || r.Mislinked == 0 {
		t.Errorf("a signed mail with a lying link kept its signature: %+v %s", r, got)
	}
}

// N1, no false positive: streaming S/MIME agents write the content in
// thousands of pieces. All of them are read.
func TestR2CMSManyPieces(t *testing.T) {
	var b []byte
	for range 10000 {
		b = append(b, 0x04, 0x02, 'a', 'b')
	}
	whole := append(append([]byte{0xa0, 0x80}, b...), 0, 0)
	k, rest, err := readTLV(whole, 0)
	if err != nil || len(rest) != 0 {
		t.Fatal(err)
	}
	if v, ok := k.octets(0); !ok || len(v) != 20000 {
		t.Fatalf("%v %d", ok, len(v))
	}
}

func FuzzCMS(f *testing.F) {
	for _, n := range []string{"enveloped.der", "enveloped-ber.der", "authenveloped.der", "signed.der", "signed-ber.der"} {
		b, _ := os.ReadFile("testdata/smime/" + n)
		f.Add(b)
	}
	f.Add(cmsHead)
	f.Fuzz(func(t *testing.T, b []byte) {
		kind, content := parseCMS(b)
		if kind != cmsSigned && content != nil || len(content) > len(b) {
			t.Fatal(kind, len(content))
		}
	})
}
