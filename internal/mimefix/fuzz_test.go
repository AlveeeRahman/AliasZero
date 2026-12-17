package mimefix

import (
	"bytes"
	"testing"
)

// To search for new inputs: go test ./internal/mimefix -run '^$' -fuzz FuzzFix -fuzztime 60s

func FuzzFix(f *testing.F) {
	f.Add([]byte("Subject: x\r\n\r\nplain\r\n"), false)
	f.Add([]byte("Content-Type: text/plain; charset=utf-8\r\n\r\n\xc3\xa9t\xc3\xa9\r\n"), false)
	f.Add([]byte("Content-Type: multipart/mixed; boundary=b\r\n\r\npre\xff\r\n--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: 8bit\r\n\r\n\xe9\r\n--b\r\nContent-Type: application/octet-stream\r\n\r\n\x00\xff\r\n--b--\r\nepi\r\n"), false)
	f.Add([]byte("Content-Type: message/rfc822\r\n\r\nContent-Type: text/html\r\n\r\n<p>\xe9</p>\r\n"), false)
	f.Add([]byte("Content-Type: multipart/signed; boundary=s\r\n\r\n--s\r\n\r\n\xe9\r\n--s--\r\n"), false)
	f.Add([]byte("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n"+string(bytes.Repeat([]byte("QUJD"), 300))+"\r\n"), true)
	f.Add([]byte("Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=E9=\r\n"+string(bytes.Repeat([]byte("x"), 1200))+"\r\n"), true)
	f.Fuzz(func(t *testing.T, raw []byte, eightBit bool) {
		out, changed := Fix(raw, eightBit)
		if !changed {
			if !bytes.Equal(out, raw) {
				t.Fatal("unchanged but the bytes differ")
			}
			return
		}
		// Base64 grows data by 4/3 plus line ends, quoted-printable by at
		// most 3 per byte plus soft breaks. Nothing should grow past that.
		if len(out) > 4*len(raw)+256 {
			t.Fatalf("output grew from %d to %d bytes", len(raw), len(out))
		}
		// Fixing a fixed message again must end, and change at most what
		// the first pass could not reach (signed parts, depth).
		Fix(out, eightBit)
	})
}
