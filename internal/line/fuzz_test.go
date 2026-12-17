package line

import (
	"bytes"
	"strings"
	"testing"
)

// To search for new inputs:
// go test ./internal/line -run '^$' -fuzz FuzzReadHeader -fuzztime 60s

func FuzzReadHeader(f *testing.F) {
	var b bytes.Buffer
	_ = writeEnvelope(&b, Envelope{From: "a@example.net", Rcpt: "b@example.org", Raw: []byte("Subject: x\r\n\r\nhi")})
	f.Add(b.Bytes())
	f.Add([]byte("AZL1\x00\x00\x00\x01\x00\x00\x00\x00b"))
	f.Add([]byte("AZL1\xff\xff\xff\xff\xff\xff\xff\xff"))
	f.Add([]byte("AZL1\x00\x02\x00\x02\x00\x00\x00\x01a\r\nb"))
	f.Add([]byte("HTTP/1.1 200 OK\r\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		from, rcpt, size, err := readHeader(bytes.NewReader(in))
		if err != nil {
			return
		}
		if size < 0 || size > MaxMessage || len(from) > maxAddress || rcpt == "" || len(rcpt) > maxAddress {
			t.Fatalf("limits not kept: %d %d %d", size, len(from), len(rcpt))
		}
		if !plainAddress(from) || !plainAddress(rcpt) || strings.ContainsAny(from+rcpt, "\r\n\x00 ") {
			t.Fatalf("unsafe address taken: %q %q", from, rcpt)
		}
		// What was read writes back to the same bytes.
		var w bytes.Buffer
		if err := writeEnvelope(&w, Envelope{From: from, Rcpt: rcpt}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(w.Bytes()[:headerSize-4], in[:headerSize-4]) || !bytes.Equal(w.Bytes()[headerSize:], in[headerSize:headerSize+len(from)+len(rcpt)]) {
			t.Fatal("header does not round trip")
		}
	})
}

func FuzzReadReply(f *testing.F) {
	f.Add([]byte("250 forwarded\n"))
	f.Add([]byte("451 busy\n"))
	f.Add([]byte("99 x\n"))
	f.Add([]byte("2500 x\n"))
	f.Add([]byte("+12 x\n"))
	f.Add(bytes.Repeat([]byte("5"), 3000))
	f.Fuzz(func(t *testing.T, in []byte) {
		r, err := readReply(bytes.NewReader(in))
		if err != nil {
			return
		}
		if r.Code < 200 || r.Code > 599 || len(r.Text) > 1024 || strings.Contains(r.Text, "\n") {
			t.Fatalf("bad reply taken: %+v", r)
		}
		// A reply written by writeReply reads back with the same code.
		var b bytes.Buffer
		if err := writeReply(&b, r.Code, r.Text); err != nil {
			t.Fatal(err)
		}
		back, err := readReply(&b)
		if err != nil || back.Code != r.Code {
			t.Fatalf("round trip: %+v %v", back, err)
		}
	})
}
