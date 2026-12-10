package seal

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Ring holds every secret the running server needs.
//
// Index is the HMAC-SHA256 key for blind indexes. It is stored as the derived
// key, never as a master key, so dropping a 1.x master after a rotation
// really drops it: the column key of the old master can't be derived from
// the index key.
//
// Legacy is the single master key of AliasZero 1.x. It opens az1 values, and
// while Keys is empty it also seals new values as az1.
//
// Keys are version 2 data keys, oldest first. The last one seals new values.
//
// Signing is the 32 byte seed of the server's ML-DSA-87 key that signs
// backups (see internal/pqc). Seal does not use it, it only travels with the
// other secrets so there is one secret to protect.
type Ring struct {
	Index   []byte
	Legacy  []byte
	Keys    [][]byte
	Signing []byte
}

const ringHeader = "aliaszero key ring v2"

// LegacyRing turns the one master key of AliasZero 1.x into a ring that
// opens and indexes exactly as 1.x did.
func LegacyRing(master []byte) (Ring, error) {
	if len(master) != KeySize {
		return Ring{}, fmt.Errorf("data key must be %d bytes, got %d", KeySize, len(master))
	}
	idx, err := hkdf.Key(sha256.New, master, nil, labelIdxV1, 32)
	if err != nil {
		return Ring{}, err
	}
	return Ring{Index: idx, Legacy: bytes.Clone(master)}, nil
}

// NewRandomRing makes the ring of a new install: a random index key, one
// version 2 data key and a signing seed.
func NewRandomRing() Ring {
	return Ring{Index: random(KeySize), Keys: [][]byte{random(KeySize)}, Signing: random(KeySize)}
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// WithNewKey returns a copy of r with a new data key added. Old keys stay, so
// values sealed with them still open while a rotation re-seals them.
func (r Ring) WithNewKey() Ring {
	c := r.Clone()
	c.Keys = append(c.Keys, random(KeySize))
	if c.Signing == nil {
		c.Signing = random(KeySize)
	}
	return c
}

// Retired returns a copy of r that keeps only the newest data key. Use it once
// every value is sealed with that key.
func (r Ring) Retired() Ring {
	c := r.Clone()
	if len(c.Keys) > 0 {
		c.Legacy = nil
		c.Keys = c.Keys[len(c.Keys)-1:]
	}
	return c
}

// WithNewSigning returns a copy of r with a new signing seed.
func (r Ring) WithNewSigning() Ring {
	c := r.Clone()
	c.Signing = random(KeySize)
	return c
}

// Clone copies every key, so changing the copy never touches r.
func (r Ring) Clone() Ring {
	c := Ring{Index: bytes.Clone(r.Index), Legacy: bytes.Clone(r.Legacy), Signing: bytes.Clone(r.Signing)}
	for _, k := range r.Keys {
		c.Keys = append(c.Keys, bytes.Clone(k))
	}
	return c
}

// IDs lists the data key ids, "az1" first for the legacy key.
func (r Ring) IDs() []string {
	var ids []string
	if r.Legacy != nil {
		ids = append(ids, "az1")
	}
	for _, k := range r.Keys {
		ids = append(ids, KeyID(k))
	}
	return ids
}

func (r Ring) check() error {
	if len(r.Index) != KeySize {
		return errors.New("key ring has no index key")
	}
	if r.Legacy == nil && len(r.Keys) == 0 {
		return errors.New("key ring has no data key")
	}
	if r.Legacy != nil && len(r.Legacy) != KeySize {
		return errors.New("key ring legacy key has the wrong length")
	}
	for _, k := range r.Keys {
		if len(k) != KeySize {
			return errors.New("key ring data key has the wrong length")
		}
	}
	if r.Signing != nil && len(r.Signing) != KeySize {
		return errors.New("key ring signing seed has the wrong length")
	}
	return nil
}

// Marshal writes the ring as text, one key per line in hex.
func (r Ring) Marshal() []byte {
	var b bytes.Buffer
	b.WriteString(ringHeader + "\n")
	fmt.Fprintf(&b, "index %x\n", r.Index)
	if r.Legacy != nil {
		fmt.Fprintf(&b, "legacy %x\n", r.Legacy)
	}
	for _, k := range r.Keys {
		fmt.Fprintf(&b, "key %x\n", k)
	}
	if r.Signing != nil {
		fmt.Fprintf(&b, "signing %x\n", r.Signing)
	}
	return b.Bytes()
}

// ParseRing reads a ring written by Marshal, or the 64 hex characters of an
// AliasZero 1.x key file.
func ParseRing(data []byte) (Ring, error) {
	text := strings.TrimSpace(string(data))
	if !strings.HasPrefix(text, ringHeader) {
		k, err := ParseKey(text)
		if err != nil {
			return Ring{}, fmt.Errorf("not a key ring and not a 1.x key: %w", err)
		}
		return LegacyRing(k)
	}
	var r Ring
	for _, line := range strings.Split(text, "\n")[1:] {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, val, _ := strings.Cut(line, " ")
		k, err := hex.DecodeString(strings.TrimSpace(val))
		if err != nil || len(k) != KeySize {
			return Ring{}, fmt.Errorf("key ring line %q: want %d hex characters", kind, KeySize*2)
		}
		switch kind {
		case "index":
			r.Index = k
		case "legacy":
			r.Legacy = k
		case "key":
			r.Keys = append(r.Keys, k)
		case "signing":
			r.Signing = k
		default:
			return Ring{}, fmt.Errorf("key ring: unknown line %q", kind)
		}
	}
	return r, r.check()
}
