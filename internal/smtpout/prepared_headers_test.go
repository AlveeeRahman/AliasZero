package smtpout

import (
	"strings"
	"testing"
)

// A prepared message goes out byte for byte, with any Headers in front of
// it, so a service's header is not lost on that path either.
func TestHeadersGoInFrontOfAPreparedMessage(t *testing.T) {
	var got []byte
	r := recordingTLS(t, "", &got)
	r.Prepared = true
	r.Headers = func(id string) string { return "X-PM-KeepID: true\r\n" }
	if err := send(t, r, idMail); err != nil {
		t.Fatal(err)
	}
	if want := "X-PM-KeepID: true\n" + strings.ReplaceAll(idMail, "\r\n", "\n"); string(got) != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	r = recordingTLS(t, "", &got)
	r.Prepared = true
	if err := send(t, r, idMail); err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.ReplaceAll(idMail, "\r\n", "\n") {
		t.Fatalf("a prepared message changed: %q", got)
	}
}
