package pipe

import (
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// KEM 0x647a is MLKEM768-X25519 in the IANA HPKE registry, from
// draft-ietf-hpke-pq. The draft is not an RFC yet, so the number is kept with
// every key and envelope, and a later KEM is one more case in kemFor.
const kemMLKEM768X25519 uint16 = 0x647a

// DefaultKEM is the KEM new sealing keys use.
const DefaultKEM = kemMLKEM768X25519

// SealKeyLife is how long a new sealing key is published for. Mail sealed to
// a key still opens for KeepAfterExpiry after that, so a message that was
// sealed just before the key expired and then sat in a queue is not lost:
// mail queues give up after about five days, and the opener refuses a seal
// older than MaxAge, so ten days covers both. A sealed message has no
// forward secrecy of its own (RFC 9180 section 9.7.4), so these two times
// together are how long a copy of the private key can open recorded mail.
const (
	SealKeyLife     = 30 * 24 * time.Hour
	KeepAfterExpiry = 10 * 24 * time.Hour
)

// ErrUnknownKEM is returned for a key or envelope whose KEM this build does
// not know.
var ErrUnknownKEM = errors.New("pipe: unknown KEM number")

func kemFor(id uint16) (hpke.KEM, error) {
	if id == kemMLKEM768X25519 {
		return hpke.MLKEM768X25519(), nil
	}
	return nil, fmt.Errorf("%w %#04x", ErrUnknownKEM, id)
}

// The KDF and AEAD are fixed for v1 of the envelope.
func kdf() hpke.KDF   { return hpke.HKDFSHA256() }
func aead() hpke.AEAD { return hpke.AES256GCM() }

// SealPublic is a sealing key as a domain publishes it.
type SealPublic struct {
	KEM     uint16
	Raw     []byte
	Expires time.Time
	pub     hpke.PublicKey
}

// ParseSealPublic reads a public key from its KEM number and bytes.
func ParseSealPublic(kem uint16, raw []byte, expires time.Time) (*SealPublic, error) {
	k, err := kemFor(kem)
	if err != nil {
		return nil, err
	}
	pub, err := k.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("pipe: sealing key: %w", err)
	}
	return &SealPublic{KEM: kem, Raw: slices.Clone(raw), Expires: expires.UTC(), pub: pub}, nil
}

// ID is the short name of the key: the first 8 bytes of SHA-256 over the KEM
// number and the key, in hex.
func (p *SealPublic) ID() string { return hex.EncodeToString(keyID(p.KEM, p.Raw)) }

func keyID(kem uint16, raw []byte) []byte {
	h := sha256.New()
	h.Write([]byte{byte(kem >> 8), byte(kem)})
	h.Write(raw)
	return h.Sum(nil)[:8]
}

// SealKey is a private sealing key held by the receiving AliasZero.
type SealKey struct {
	Public *SealPublic
	priv   hpke.PrivateKey
}

// NewSealKey makes a key with the default KEM that is published until
// now+SealKeyLife.
func NewSealKey(now time.Time) (*SealKey, error) {
	k, _ := kemFor(DefaultKEM)
	priv, err := k.GenerateKey()
	if err != nil {
		return nil, err
	}
	raw := priv.PublicKey().Bytes()
	pub, err := ParseSealPublic(DefaultKEM, raw, now.Add(SealKeyLife).Truncate(time.Second))
	if err != nil {
		return nil, err
	}
	return &SealKey{Public: pub, priv: priv}, nil
}

// Key files have three lines:
//
//	aliaszero pipe-seal-private 647a v1
//	expires 2027-03-16T21:00:00Z
//	<base64 of the private key>
const sealFileKind = "pipe-seal-private"

// Marshal returns the private key file.
func (k *SealKey) Marshal() ([]byte, error) {
	b, err := k.priv.Bytes()
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "aliaszero %s %04x v1\nexpires %s\n%s\n",
		sealFileKind, k.Public.KEM, k.Public.Expires.Format(time.RFC3339), base64.StdEncoding.EncodeToString(b)), nil
}

// ParseSealKey reads a private key file.
func ParseSealKey(data []byte) (*SealKey, error) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	bad := errors.New("pipe: not an aliaszero sealing key file")
	if len(lines) != 3 {
		return nil, bad
	}
	var kind, ver string
	var kem uint16
	if n, _ := fmt.Sscanf(strings.TrimSpace(lines[0]), "aliaszero %s %04x %s", &kind, &kem, &ver); n != 3 || kind != sealFileKind || ver != "v1" {
		return nil, bad
	}
	exp, ok := strings.CutPrefix(strings.TrimSpace(lines[1]), "expires ")
	if !ok {
		return nil, bad
	}
	expires, err := time.Parse(time.RFC3339, exp)
	if err != nil {
		return nil, fmt.Errorf("pipe: sealing key expiry: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[2]))
	if err != nil {
		return nil, fmt.Errorf("pipe: sealing key: %w", err)
	}
	k, err := kemFor(kem)
	if err != nil {
		return nil, err
	}
	priv, err := k.NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("pipe: sealing key: %w", err)
	}
	pub, err := ParseSealPublic(kem, priv.PublicKey().Bytes(), expires)
	if err != nil {
		return nil, err
	}
	return &SealKey{Public: pub, priv: priv}, nil
}

// Keys is the set of private sealing keys in a directory, one file per key
// named seal-<id>.key.
type Keys struct {
	Dir string
}

// fileName is the file a key lives in.
func (ks Keys) fileName(id string) string { return filepath.Join(ks.Dir, "seal-"+id+".key") }

// Add writes a new key file, readable only by its owner.
func (ks Keys) Add(k *SealKey) error {
	if err := os.MkdirAll(ks.Dir, 0o700); err != nil {
		return err
	}
	b, err := k.Marshal()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(ks.fileName(k.Public.ID()), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Load reads every key file, newest expiry first. A key file other users can
// read is refused, as the Line key is.
func (ks Keys) Load() ([]*SealKey, error) {
	names, err := filepath.Glob(filepath.Join(ks.Dir, "seal-*.key"))
	if err != nil {
		return nil, err
	}
	var out []*SealKey
	for _, n := range names {
		fi, err := os.Stat(n)
		if err != nil {
			return nil, err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("sealing key %s can be read by other users (mode %v), run: chmod 600 %s", n, fi.Mode().Perm(), n)
		}
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		k, err := ParseSealKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b *SealKey) int { return b.Public.Expires.Compare(a.Public.Expires) })
	return out, nil
}

// Prune deletes key files that expired more than KeepAfterExpiry ago and
// returns their ids. Mail sealed to them can no longer be opened, which is
// the point: an old key that is gone can't be used to open old mail.
func (ks Keys) Prune(now time.Time) ([]string, error) {
	keys, err := ks.Load()
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, k := range keys {
		if now.After(k.Public.Expires.Add(KeepAfterExpiry)) {
			if err := os.Remove(ks.fileName(k.Public.ID())); err != nil {
				return gone, err
			}
			gone = append(gone, k.Public.ID())
		}
	}
	return gone, nil
}

// Published returns the keys to put in the policy file: those not yet
// expired, newest first, at most two (the current one and the one before it
// during a rotation).
func Published(keys []*SealKey, now time.Time) []*SealPublic {
	var out []*SealPublic
	for _, k := range keys {
		if now.Before(k.Public.Expires) && len(out) < MaxSealKeys {
			out = append(out, k.Public)
		}
	}
	return out
}
