package shield

import (
	"encoding/base64"
	"strings"
	"testing"
)

// FS7: a part with two Content-Type or two Content-Transfer-Encoding
// fields is read one way here and may be read the other way by a mail app.
// Inside a signed mail it is a change, so the clean copy goes out.
func TestR5SignedPartWithTwoTypes(t *testing.T) {
	page := `<html><body><p>Hello</p><script>alert(1)</script><img src="http://track.evil.test/p.gif" width=1 height=1><a href="mailto:eve@evil.test">x</a></body></html>`
	for name, inner := range map[string]string{
		"two types":     "Content-Type: text/plain; charset=utf-8\nContent-Type: text/html; charset=utf-8\n\n" + page,
		"two encodings": "Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: 7bit\nContent-Transfer-Encoding: base64\n\n" + base64.StdEncoding.EncodeToString([]byte(page)),
		"two names":     "Content-Type: text/plain; charset=utf-8\nContent-Disposition: inline\nContent-Disposition: attachment; filename=run.hta\n\nhi",
	} {
		got, r, err := cleanStart(t, clearSigned(inner))
		if err != nil {
			t.Fatal(name, err)
		}
		// The copy has one type, the one read here. Under text/plain the
		// page is words on the screen, which nothing runs.
		if strings.Contains(got, "multipart/signed") || strings.Count(strings.ToLower(got), "content-type: text/") > 1 || strings.Contains(got, "text/html") && strings.Contains(got, "<script") {
			t.Errorf("%s: the signed original passed: %+v\n%s", name, r.Notes, got)
		}
	}
	// One of each still passes as it came.
	got, r, _ := cleanStart(t, clearSigned("Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 7bit\n\nHello"))
	if !strings.Contains(got, "multipart/signed") || r.Lossy() {
		t.Errorf("%+v %s", r.Notes, got)
	}
}
