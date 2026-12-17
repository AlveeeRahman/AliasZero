package mimefix

import (
	"bytes"
	"strings"
	"testing"
)

func parts(n int) []byte {
	var b strings.Builder
	b.WriteString("Content-Type: multipart/mixed; boundary=b\r\n\r\n")
	for i := 0; i < n; i++ {
		b.WriteString("--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\xc3\xa9\r\n")
	}
	b.WriteString("--b--\r\n")
	return []byte(b.String())
}

func TestFixStopsAtMaxParts(t *testing.T) {
	raw := parts(MaxParts + 1)
	out, changed := Fix(raw, false)
	if changed || !bytes.Equal(out, raw) {
		t.Fatal("a message with too many parts was rewritten")
	}
	raw = parts(10)
	if out, changed := Fix(raw, false); !changed || needs(out, false) {
		t.Fatal("a small message was not fixed")
	}
}
