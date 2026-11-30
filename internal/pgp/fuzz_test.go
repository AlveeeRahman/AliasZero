package pgp

import (
	"testing"
	"time"
)

// FuzzParseKey feeds arbitrary bytes to the key parser, which reads keys from
// the settings and from WKD lookups on the network. It must only ever return
// an error, never panic.
func FuzzParseKey(f *testing.F) {
	f.Add([]byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxsBN\n-----END PGP PUBLIC KEY BLOCK-----\n"))
	f.Add([]byte{0x99, 0x00, 0x0d, 0x04})
	f.Add([]byte{})
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, data []byte) {
		if k, err := ParseKey(data, now); err == nil && k == nil {
			t.Fatalf("no error and no key")
		}
	})
}
