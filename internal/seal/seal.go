// Package seal encrypts sensitive SQLite columns and makes blind indexes for
// the columns AliasZero has to search by.
//
// Each 32 byte data key is turned with HKDF-SHA256 into an AES-256-GCM key
// (random 96 bit nonce per value). A separate HMAC-SHA256 key makes the blind
// indexes. Every ciphertext is bound to its row and column through the GCM
// additional data, so a value copied into another row does not decrypt.
//
// The keys live in a Ring. A ring can hold more than one data key, which is
// how a rotation works: add a key, re-seal every value with it, then drop the
// old one. Each version 2 value names the key that sealed it.
//
// Someone who copies the database file without the key ring sees no customer
// names, no customer addresses, no Message-IDs and no reply tokens. Someone
// who has the running server and its key ring can read everything, as the
// server itself must.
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

// KeySize is the length of a data key in bytes.
const KeySize = 32

// A sealed value starts with a prefix, so a plain value from an old database
// is never mistaken for ciphertext and the format can change later.
//
//	az1:<base64>        version 1, sealed with the one key of AliasZero 1.x
//	az2:<id>:<base64>   version 2, sealed with the data key whose id is <id>
const (
	prefixV1 = "az1:"
	prefixV2 = "az2:"
)

// HKDF labels. The v1 labels are those of AliasZero 1.x and must not change,
// or old databases stop opening.
const (
	labelEncV1 = "aliaszero column encryption v1"
	labelIdxV1 = "aliaszero blind index v1"
	labelEncV2 = "aliaszero column encryption v2"
	labelID    = "aliaszero key id v1"
)

// Sealer encrypts, decrypts and indexes values.
type Sealer struct {
	legacy   cipher.AEAD            // opens az1 values, nil once rotated away
	keys     map[string]cipher.AEAD // opens az2 values by key id
	activeID string                 // "" means new values are written as az1
	indexKey []byte
}

// New derives the keys from one 32 byte master key, the way AliasZero 1.x
// does. New values are written as az1, so a 1.x binary can still read the
// database if the operator goes back.
func New(master []byte) (*Sealer, error) {
	r, err := LegacyRing(master)
	if err != nil {
		return nil, err
	}
	return NewRing(r)
}

// NewRing builds a Sealer from a key ring. The last key in r.Keys seals new
// values. With no Keys, the legacy key seals new values as az1.
func NewRing(r Ring) (*Sealer, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	s := &Sealer{keys: map[string]cipher.AEAD{}, indexKey: append([]byte(nil), r.Index...)}
	if r.Legacy != nil {
		a, err := gcm(r.Legacy, labelEncV1)
		if err != nil {
			return nil, err
		}
		s.legacy = a
	}
	for _, k := range r.Keys {
		a, err := gcm(k, labelEncV2)
		if err != nil {
			return nil, err
		}
		id := KeyID(k)
		s.keys[id] = a
		s.activeID = id
	}
	return s, nil
}

func gcm(master []byte, label string) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, master, nil, label, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// KeyID names a data key with 8 hex characters derived from it, so a sealed
// value says which key opens it without giving the key away.
func KeyID(master []byte) string {
	id, _ := hkdf.Key(sha256.New, master, nil, labelID, 4)
	return hex.EncodeToString(id)
}

// ActiveID is the id of the key that seals new values, or "az1" when new
// values are still written in the 1.x format.
func (s *Sealer) ActiveID() string {
	if s.activeID == "" {
		return "az1"
	}
	return s.activeID
}

// Seal encrypts plaintext. ad names the row and column, for example
// "thread:<index>:customer_addr".
func (s *Sealer) Seal(plaintext, ad string) string {
	a, head := s.legacy, prefixV1
	if s.activeID != "" {
		a, head = s.keys[s.activeID], prefixV2+s.activeID+":"
	}
	nonce := make([]byte, a.NonceSize())
	_, _ = rand.Read(nonce)
	ct := a.Seal(nonce, nonce, []byte(plaintext), []byte(ad))
	return head + base64.RawStdEncoding.EncodeToString(ct)
}

// ErrTampered means a value did not decrypt: wrong key, wrong row or edited.
var ErrTampered = errors.New("sealed value does not decrypt with this key")

// ErrUnknownKey means a value names a data key this ring does not hold.
var ErrUnknownKey = errors.New("sealed value names a data key this server does not have")

// Open decrypts a value made by Seal with the same ad.
func (s *Sealer) Open(sealed, ad string) (string, error) {
	var a cipher.AEAD
	var rest string
	switch {
	case strings.HasPrefix(sealed, prefixV1):
		a, rest = s.legacy, sealed[len(prefixV1):]
		if a == nil {
			return "", ErrUnknownKey
		}
	case strings.HasPrefix(sealed, prefixV2):
		id, r, ok := strings.Cut(sealed[len(prefixV2):], ":")
		if !ok {
			return "", ErrTampered
		}
		if a = s.keys[id]; a == nil {
			return "", ErrUnknownKey
		}
		rest = r
	default:
		return "", ErrTampered
	}
	ct, err := base64.RawStdEncoding.DecodeString(rest)
	if err != nil || len(ct) < a.NonceSize() {
		return "", ErrTampered
	}
	pt, err := a.Open(nil, ct[:a.NonceSize()], ct[a.NonceSize():], []byte(ad))
	if err != nil {
		return "", ErrTampered
	}
	return string(pt), nil
}

// Current reports whether a sealed value is already sealed with the key that
// seals new values, so a rotation can skip it.
func (s *Sealer) Current(sealed string) bool {
	if s.activeID == "" {
		return strings.HasPrefix(sealed, prefixV1)
	}
	return strings.HasPrefix(sealed, prefixV2+s.activeID+":")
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
