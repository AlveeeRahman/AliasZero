package smtpout

import (
	"bufio"
	"bytes"
	"net/textproto"
	"strings"
	"testing"
)

// What net/smtp would put on the wire for raw.
func wire(raw []byte) string {
	var b bytes.Buffer
	bw := bufio.NewWriter(&b)
	d := textproto.NewWriter(bw).DotWriter()
	_, _ = d.Write(CanonicalLines(raw))
	_ = d.Close()
	return b.String()
}

func TestABareCRCannotEndTheMessageEarly(t *testing.T) {
	got := wire([]byte("Subject: hi\r\n\r\nhello\r.\r\nMAIL FROM:<x@example.invalid>\r\n"))
	if strings.Contains(got, "\r.\r\n") || strings.Count(got, "\r\n.\r\n") != 1 || !strings.HasSuffix(got, "\r\n.\r\n") {
		t.Fatalf("the only end of data must be the real one: %q", got)
	}
	if !strings.Contains(got, "\r\n..\r\n") {
		t.Fatalf("the smuggled dot was not escaped: %q", got)
	}
}

func TestNormalMailIsUnchanged(t *testing.T) {
	raw := []byte("Subject: hi\r\n\r\nline one\r\nline two\r\n")
	if got := CanonicalLines(raw); !bytes.Equal(got, raw) {
		t.Fatalf("changed: %q", got)
	}
}
