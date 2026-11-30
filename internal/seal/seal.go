// Package seal encrypts sensitive SQLite columns and makes blind indexes for
// the columns AliasZero has to search by.
//
// One 32 byte master key is split with HKDF-SHA256 into an encryption key
// (AES-256-GCM, random 96 bit nonce per value) and an index key
// (HMAC-SHA256). Every ciphertext is bound to its row and column through the
// GCM additional data, so a value copied into another row does not decrypt.
//
// Someone who copies the database file (a backup, a stray scp, a stolen
// disk image without the key) sees no customer names, no customer addresses,
// no Message-IDs and no reply tokens. Someone who has the running server and
// its key can read everything, as the server itself must.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// KeySize is the length of the master key in bytes.
const KeySize = 32

// prefix marks a sealed value, so a plain value from an old database is
// never mistaken for ciphertext and the format can change later.
const prefix = "az1:"

// Sealer encrypts, decrypts and indexes values.
type Sealer struct {
	aead     cipher.AEAD
	indexKey []byte
}

// New derives the keys from a 32 byte master key.
func New(master []byte) (*Sealer, error) {
	if len(master) != KeySize {
		return nil, fmt.Errorf("data key must be %d bytes, got %d", KeySize, len(master))
	}
	encKey, err := hkdf.Key(sha256.New, master, nil, "aliaszero column encryption v1", 32)
	if err != nil {
		return nil, err
	}
	idxKey, err := hkdf.Key(sha256.New, master, nil, "aliaszero blind index v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead, indexKey: idxKey}, nil
}

// Seal encrypts plaintext. ad names the row and column, for example
// "thread:<index>:customer_addr".
func (s *Sealer) Seal(plaintext, ad string) string {
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce)
	ct := s.aead.Seal(nonce, nonce, []byte(plaintext), []byte(ad))
	return prefix + base64.RawStdEncoding.EncodeToString(ct)
}

// ErrTampered means a value did not decrypt: wrong key, wrong row or edited.
var ErrTampered = errors.New("sealed value does not decrypt with this key")

// Open decrypts a value made by Seal with the same ad.
func (s *Sealer) Open(sealed, ad string) (string, error) {
	rest, ok := strings.CutPrefix(sealed, prefix)
	if !ok {
		return "", ErrTampered
	}
	ct, err := base64.RawStdEncoding.DecodeString(rest)
	if err != nil || len(ct) < s.aead.NonceSize() {
		return "", ErrTampered
	}
	pt, err := s.aead.Open(nil, ct[:s.aead.NonceSize()], ct[s.aead.NonceSize():], []byte(ad))
	if err != nil {
		return "", ErrTampered
	}
	return string(pt), nil
}

// Index is a keyed hash for equality lookups. kind keeps different columns
// apart, so a Message-ID and an address never share an index value.
func (s *Sealer) Index(kind, value string) string {
	m := hmac.New(sha256.New, s.indexKey)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))
}

// ParseKey reads a key written as 64 hex characters.
func ParseKey(v string) ([]byte, error) {
	k, err := hex.DecodeString(strings.TrimSpace(v))
	if err != nil || len(k) != KeySize {
		return nil, fmt.Errorf("data key must be %d hex characters (openssl rand -hex 32)", KeySize*2)
	}
	return k, nil
}

// NewKeyHex makes a fresh key as hex.
func NewKeyHex() string {
	k := make([]byte, KeySize)
	_, _ = rand.Read(k)
	return hex.EncodeToString(k)
}

// LoadOrCreateKeyFile reads the key at path, or writes a new one with mode
// 0600 if the file does not exist. It refuses a key file that other users
// can read. created reports whether a new key was written.
func LoadOrCreateKeyFile(path string) (key []byte, created bool, err error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, false, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, false, fmt.Errorf("create data key file: %w", err)
		}
		hexKey := NewKeyHex()
		if _, err := f.WriteString(hexKey + "\n"); err != nil {
			f.Close()
			return nil, false, err
		}
		if err := f.Close(); err != nil {
			return nil, false, err
		}
		k, err := ParseKey(hexKey)
		return k, true, err
	}
	if err != nil {
		return nil, false, err
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return nil, false, fmt.Errorf("data key file %s can be read by other users (mode %v), run: chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	k, err := ParseKey(string(raw))
	return k, false, err
}
