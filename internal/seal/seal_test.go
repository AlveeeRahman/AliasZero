package seal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTest(t *testing.T) *Sealer {
	t.Helper()
	k, _ := ParseKey(strings.Repeat("ab", 32))
	s, err := New(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSealedValuesRoundTripAndStayBoundToTheirRow(t *testing.T) {
	s := newTest(t)
	c := s.Seal("jane@customer.example", "thread:1:addr")
	if strings.Contains(c, "jane") || !strings.HasPrefix(c, prefixV1) {
		t.Fatalf("not sealed: %s", c)
	}
	if c == s.Seal("jane@customer.example", "thread:1:addr") {
		t.Fatal("same plaintext gave the same ciphertext, nonce reused")
	}
	if got, err := s.Open(c, "thread:1:addr"); err != nil || got != "jane@customer.example" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := s.Open(c, "thread:2:addr"); err != ErrTampered {
		t.Fatal("a value moved to another row decrypted")
	}
	// Change one character of the ciphertext. Picking a different letter
	// each time keeps the edit real even when the value already ends in it.
	last := c[len(c)-2]
	swap := byte('A')
	if last == 'A' {
		swap = 'B'
	}
	if _, err := s.Open(c[:len(c)-2]+string(swap)+c[len(c)-1:], "thread:1:addr"); err != ErrTampered {
		t.Fatal("an edited value decrypted")
	}
	k2, _ := ParseKey(strings.Repeat("cd", 32))
	other, _ := New(k2)
	if _, err := other.Open(c, "thread:1:addr"); err != ErrTampered {
		t.Fatal("decrypted with the wrong key")
	}
}

func TestIndexesAreKeyedAndKeptApartByKind(t *testing.T) {
	s := newTest(t)
	if s.Index("addr", "x") == s.Index("msgid", "x") {
		t.Fatal("kinds share index values")
	}
	if s.Index("addr", "x") != s.Index("addr", "x") || len(s.Index("addr", "x")) != 64 {
		t.Fatal("index not stable")
	}
}

func TestKeyFileIsCreatedPrivateAndRefusedWhenOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "aliaszero.key")
	k1, created, err := LoadOrCreateKeyFile(path)
	if err != nil || !created || len(k1) != KeySize {
		t.Fatalf("create: %v %v", created, err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	k2, created, err := LoadOrCreateKeyFile(path)
	if err != nil || created || string(k1) != string(k2) {
		t.Fatalf("reload: %v %v", created, err)
	}
	os.Chmod(path, 0o644)
	if _, _, err := LoadOrCreateKeyFile(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("world-readable key accepted: %v", err)
	}
	if _, err := ParseKey("short"); err == nil {
		t.Fatal("short key accepted")
	}
}
