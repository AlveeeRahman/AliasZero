package pgp

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// MaxPlaintext is the most a decrypted message may hold, in bytes. Packed
// data can grow a lot when it is unpacked, so the limit stops a small mail
// from filling memory.
const MaxPlaintext = 40 << 20

// ErrNotForRelay means a message is encrypted, but not to the relay's key.
var ErrNotForRelay = errors.New("the message is not encrypted to the relay's key")

// KeyStore keeps the relay's private key. The store seals it at rest.
type KeyStore interface {
	RelayKey(ctx context.Context) (data []byte, found bool, err error)
	PutRelayKey(ctx context.Context, data []byte) error
}

// RelayKey is the relay's own OpenPGP key. People who write to a support
// address or a reply address can encrypt to it, and the relay can then open
// the mail, clean it and encrypt it again for the person it goes to.
//
// The primary key (Ed25519) only signs. Mail is encrypted to subkeys
// (X25519) that each work for Lifetime. A new subkey is made when the newest
// one has less than half its lifetime left, and a subkey's secret part is
// deleted Lifetime after it expires. Mail encrypted to an old key can be read
// in that time, and not after. This is the rotation that the Autocrypt v2
// draft describes, with version 4 keys so that every mail app can use them.
//
// Deleting a key protects mail that someone copied on the way, once the key
// is gone. It does not protect mail while the key exists: whoever runs the
// relay, or breaks into it, can read what passes through.
type RelayKey struct {
	Lifetime time.Duration
	Now      func() time.Time

	store KeyStore
	mu    sync.Mutex
	e     *openpgp.Entity
}

// ReadRelayKey loads the stored relay key without making or changing one,
// for doctor and the command line. found is false when there is none yet.
func ReadRelayKey(ctx context.Context, st KeyStore, lifetime time.Duration, now func() time.Time) (r *RelayKey, found bool, err error) {
	if now == nil {
		now = time.Now
	}
	if lifetime < 48*time.Hour {
		return nil, false, errors.New("the key lifetime must be at least two days")
	}
	r = &RelayKey{Lifetime: lifetime, Now: now, store: st}
	data, found, err := st.RelayKey(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("load relay key: %w", err)
	}
	if !found {
		return r, false, nil
	}
	e, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(data)))
	if err != nil {
		return nil, true, fmt.Errorf("read relay key: %w", err)
	}
	if e.PrivateKey == nil || e.PrivateKey.Encrypted {
		return nil, true, errors.New("the stored relay key has no usable private part")
	}
	r.e = e
	return r, true, nil
}

// OpenRelayKey loads the relay's key, makes one if there is none, and
// rotates it. uid is the user ID the stored key is made with. It is never
// published: Cert and Autocrypt put the address asked for in its place.
func OpenRelayKey(ctx context.Context, st KeyStore, uid string, lifetime time.Duration, now func() time.Time) (*RelayKey, error) {
	r, found, err := ReadRelayKey(ctx, st, lifetime, now)
	if err != nil {
		return nil, err
	}
	if !found {
		e, err := openpgp.NewEntity("", "", uid, r.config(r.Now(), 0))
		if err != nil {
			return nil, fmt.Errorf("make relay key: %w", err)
		}
		// NewEntity adds a subkey that never expires. Rotate makes ours.
		e.Subkeys = nil
		r.e = e
	}
	if _, err := r.Rotate(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

// Armored is Cert in ASCII armor, for people to import by hand.
func (r *RelayKey) Armored(addr string) (string, error) {
	c, err := r.Cert(addr)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	w, err := armor.Encode(&b, "PGP PUBLIC KEY BLOCK", nil)
	if err != nil {
		return "", err
	}
	w.Write(c)
	if err := w.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}

func (r *RelayKey) config(t time.Time, lifetime time.Duration) *packet.Config {
	return &packet.Config{
		Algorithm:       packet.PubKeyAlgoEdDSA,
		Curve:           packet.Curve25519,
		DefaultHash:     stdcrypto.SHA256,
		DefaultCipher:   packet.CipherAES256,
		KeyLifetimeSecs: uint32(lifetime / time.Second),
		Time:            func() time.Time { return t },
	}
}

func expiry(s *openpgp.Subkey) time.Time {
	if len(s.Bindings) == 0 {
		return time.Time{}
	}
	sig := s.Bindings[len(s.Bindings)-1].Packet
	if sig.KeyLifetimeSecs == nil || *sig.KeyLifetimeSecs == 0 {
		return time.Time{}
	}
	return s.PublicKey.CreationTime.Add(time.Duration(*sig.KeyLifetimeSecs) * time.Second)
}

// Rotate adds a subkey when one is due and deletes the secret parts that
// are past their time. It reports whether the stored key changed. The relay
// calls it on start and every hour.
func (r *RelayKey) Rotate(ctx context.Context) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Now()
	changed := false
	// Work on a new list and put the old one back if the save fails, so a
	// subkey that was never saved is never published.
	old := r.e.Subkeys
	kept := make([]openpgp.Subkey, 0, len(old)+1)
	for _, s := range old {
		end := expiry(&s)
		if end.IsZero() || now.After(end.Add(r.Lifetime)) {
			changed = true
			continue
		}
		kept = append(kept, s)
	}
	r.e.Subkeys = kept
	var newest time.Time
	for _, s := range r.e.Subkeys {
		if end := expiry(&s); end.After(newest) {
			newest = end
		}
	}
	if newest.Sub(now) < r.Lifetime/2 {
		if err := r.e.AddEncryptionSubkey(r.config(now, r.Lifetime)); err != nil {
			r.e.Subkeys = old
			return false, fmt.Errorf("add relay subkey: %w", err)
		}
		changed = true
	}
	if !changed {
		return false, nil
	}
	var b bytes.Buffer
	if err := r.e.SerializePrivateWithoutSigning(&b, nil); err != nil {
		r.e.Subkeys = old
		return false, err
	}
	if err := r.store.PutRelayKey(ctx, b.Bytes()); err != nil {
		r.e.Subkeys = old
		return false, fmt.Errorf("save relay key: %w", err)
	}
	return true, nil
}

// Fingerprint is the primary key's fingerprint in hex.
func (r *RelayKey) Fingerprint() string {
	return strings.ToUpper(fmt.Sprintf("%X", r.e.PrimaryKey.Fingerprint))
}

// SubkeyInfo describes one encryption subkey, for doctor.
type SubkeyInfo struct {
	ID      string
	Created time.Time
	Expires time.Time
	WipedAt time.Time // when the secret part is deleted
	Expired bool
}

// Subkeys lists the encryption subkeys, oldest first.
func (r *RelayKey) Subkeys() []SubkeyInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Now()
	var out []SubkeyInfo
	for _, s := range r.e.Subkeys {
		end := expiry(&s)
		out = append(out, SubkeyInfo{
			ID:      s.PublicKey.KeyIdString(),
			Created: s.PublicKey.CreationTime,
			Expires: end,
			WipedAt: end.Add(r.Lifetime),
			Expired: !now.Before(end),
		})
	}
	return out
}

// certEntity is a copy of the key whose only user ID is addr, and whose
// subkeys are the ones that work now (or only the newest, when newest is
// set). The user ID is signed with the primary key's own creation time, so
// the signature does not tell when the address was first looked up.
func (r *RelayKey) certEntity(addr string, newest bool) (*openpgp.Entity, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Now()
	c := &openpgp.Entity{
		PrimaryKey: r.e.PrimaryKey,
		PrivateKey: r.e.PrivateKey,
		Identities: map[string]*openpgp.Identity{},
	}
	for _, s := range r.e.Subkeys {
		if end := expiry(&s); !now.Before(end) || s.PublicKey.CreationTime.After(now) {
			continue
		}
		s.Primary = c
		if newest && len(c.Subkeys) > 0 {
			if s.PublicKey.CreationTime.After(c.Subkeys[0].PublicKey.CreationTime) {
				c.Subkeys[0] = s
			}
			continue
		}
		c.Subkeys = append(c.Subkeys, s)
	}
	if len(c.Subkeys) == 0 {
		return nil, errors.New("the relay key has no subkey that works now")
	}
	if err := c.AddUserId("", "", addr, r.config(r.e.PrimaryKey.CreationTime, 0)); err != nil {
		return nil, fmt.Errorf("user ID %q: %w", addr, err)
	}
	return c, nil
}

// Cert is the public key for addr, in binary, as a Web Key Directory
// serves it: one user ID, the address asked for, and the subkeys that work
// now. Every address shares one primary key, so the fingerprint is the
// same everywhere, but a key that listed the other user IDs would show
// every customer's reply address to anyone who looked one up.
func (r *RelayKey) Cert(addr string) ([]byte, error) {
	c, err := r.certEntity(addr, false)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := c.Serialize(&b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Autocrypt is the value of an Autocrypt header (Autocrypt Level 1) for
// mail from addr: the address and the key with one user ID and the newest
// subkey, five packets in all. The key data is split by spaces, which
// readers ignore, so the header can be folded.
func (r *RelayKey) Autocrypt(addr string) (string, error) {
	c, err := r.certEntity(addr, true)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := c.Serialize(&b); err != nil {
		return "", err
	}
	data := base64.StdEncoding.EncodeToString(b.Bytes())
	var parts []string
	for len(data) > 64 {
		parts = append(parts, data[:64])
		data = data[64:]
	}
	parts = append(parts, data)
	return "addr=" + addr + "; keydata= " + strings.Join(parts, " "), nil
}

// signer is the relay key as a gopenpgp key, with the user ID addr, for
// signing mail sent as addr.
func (r *RelayKey) signer(addr string) (*crypto.Key, error) {
	c, err := r.certEntity(addr, true)
	if err != nil {
		return nil, err
	}
	return crypto.NewKeyFromEntity(c)
}

// Decrypt opens a message encrypted to the relay key, armored or binary,
// and returns what was inside. Signatures inside are not checked and are
// dropped: the relay can't know the writer's key, and the mail is signed
// again when it goes on. ErrNotForRelay means none of the message's
// recipients is a relay subkey, or the subkey's secret part is gone.
func (r *RelayKey) Decrypt(data []byte) ([]byte, error) {
	var in io.Reader = bytes.NewReader(data)
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN PGP MESSAGE-----")) {
		block, err := armor.Decode(bytes.NewReader(bytes.TrimSpace(data)))
		if err != nil {
			return nil, fmt.Errorf("read armor: %w", err)
		}
		if block.Type != "PGP MESSAGE" {
			return nil, fmt.Errorf("unexpected armor %q", block.Type)
		}
		in = block.Body
	}
	r.mu.Lock()
	keys := openpgp.EntityList{r.e}
	md, err := openpgp.ReadMessage(in, keys, nil, &packet.Config{})
	r.mu.Unlock()
	if err != nil {
		if errors.Is(err, pgperrors.ErrKeyIncorrect) {
			return nil, ErrNotForRelay
		}
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	if !md.IsEncrypted || md.DecryptedWith.PrivateKey == nil {
		return nil, errors.New("the message is not encrypted")
	}
	out, err := io.ReadAll(io.LimitReader(md.UnverifiedBody, MaxPlaintext+1))
	if err != nil {
		// A broken integrity check lands here. The message is refused.
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	if len(out) > MaxPlaintext {
		return nil, fmt.Errorf("the decrypted message is larger than %d bytes", MaxPlaintext)
	}
	return out, nil
}

// EncryptSigned is Encrypt with a signature by the relay key, made under
// the user ID from, the address the mail is sent as.
func (r *RelayKey) EncryptSigned(to *Key, from string, h textproto.MIMEHeader, body []byte, now time.Time) (textproto.MIMEHeader, []byte, error) {
	s, err := r.signer(from)
	if err != nil {
		return nil, nil, err
	}
	return encrypt(to, s, h, body, now)
}
