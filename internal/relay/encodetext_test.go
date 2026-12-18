package relay

import (
	"mime"
	"strings"
	"testing"
)

// When a Subject has raw 8-bit text beside an encoded word in a charset Go
// can't decode, the encoded word is kept as it is and only the raw words are
// encoded, so the owner's mail program still decodes both (RFC 2047
// section 6) and the spaces survive (section 6.2).
func TestEncodeTextKeepsEncodedWordsGoCannotDecode(t *testing.T) {
	in := "Re: =?windows-1252?q?caf=E9?= crème brûlée"
	got := encodeText(in)
	if strings.Contains(got, "=3D?windows") || strings.Contains(got, "windows-1252?q?caf=3DE9") {
		t.Fatalf("encoded word encoded again: %q", got)
	}
	if !strings.Contains(got, "=?windows-1252?q?caf=E9?=") {
		t.Fatalf("encoded word lost: %q", got)
	}
	for i := 0; i < len(got); i++ {
		if got[i] >= 0x80 {
			t.Fatalf("raw 8-bit byte left: %q", got)
		}
	}
	// Decode the part Go knows and check the words and spaces.
	tail := got[strings.Index(got, "?= ")+3:]
	dec, err := new(mime.WordDecoder).DecodeHeader(tail)
	if err != nil || dec != " crème brûlée" {
		t.Fatalf("tail %q decodes to %q %v", tail, dec, err)
	}

	plain := encodeText("Café au lait")
	if dec, err := new(mime.WordDecoder).DecodeHeader(plain); err != nil || dec != "Café au lait" {
		t.Fatalf("%q decodes to %q %v", plain, dec, err)
	}
}
