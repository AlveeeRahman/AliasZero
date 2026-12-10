package pgp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

type memKeys struct {
	data   []byte
	writes int
}

func (m *memKeys) RelayKey(context.Context) ([]byte, bool, error) {
	return m.data, m.data != nil, nil
}

func (m *memKeys) PutRelayKey(_ context.Context, d []byte) error {
	m.data = append([]byte(nil), d...)
	m.writes++
	return nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

const day = 24 * time.Hour

// start is now, because keys the tests make with gopenpgp are made now and
// must not look newer than the relay's clock.
var start = time.Now().UTC().Truncate(time.Second)

func newRelayKey(t *testing.T) (*RelayKey, *memKeys, *clock) {
	t.Helper()
	st := &memKeys{}
	c := &clock{t: start}
	r, err := OpenRelayKey(context.Background(), st, "support@example.com", 10*day, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return r, st, c
}

// encryptTo encrypts plain to the public key in cert, as a mail app would
// after finding it in a Web Key Directory.
func encryptTo(t *testing.T, cert []byte, plain string, at time.Time) []byte {
	t.Helper()
	k, err := crypto.NewKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.PGP().Encryption().Recipient(k).EncryptionTime(at.Unix()).New()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := enc.Encrypt([]byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	a, err := msg.ArmorBytes()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRelayKeyCertHasOnlyTheAddressAsked(t *testing.T) {
	r, _, _ := newRelayKey(t)
	cert, err := r.Cert("reply+abcdefghijklmnopqrst@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cert, []byte("support@example.com")) {
		t.Fatal("the certificate for a reply address names the support address")
	}
	e, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(cert)))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Identities) != 1 || e.PrivateKey != nil {
		t.Fatalf("want one user ID and no secret part, got %d IDs, private=%v", len(e.Identities), e.PrivateKey != nil)
	}
	if e.PrimaryKey.Version != 4 {
		t.Fatalf("want a version 4 key, got %d", e.PrimaryKey.Version)
	}
	if _, err := ParseKey(cert, r.Now()); err != nil {
		t.Fatalf("the published key is not usable by the relay's own parser: %v", err)
	}
}

func TestRelayKeyRoundTripAndReload(t *testing.T) {
	r, st, c := newRelayKey(t)
	cert, _ := r.Cert("support@example.com")
	ct := encryptTo(t, cert, "hello from the boss", c.t)
	got, err := r.Decrypt(ct)
	if err != nil || string(got) != "hello from the boss" {
		t.Fatalf("decrypt: %q %v", got, err)
	}
	again, err := OpenRelayKey(context.Background(), st, "support@example.com", 10*day, c.now)
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint() != r.Fingerprint() {
		t.Fatal("reloading made a new key")
	}
	if got, err := again.Decrypt(ct); err != nil || string(got) != "hello from the boss" {
		t.Fatalf("decrypt after reload: %q %v", got, err)
	}
}

func TestRelayKeyRotatesAndForgets(t *testing.T) {
	r, st, c := newRelayKey(t)
	cert, _ := r.Cert("support@example.com")
	old := encryptTo(t, cert, "old mail", c.t)

	c.t = c.t.Add(4 * day)
	if changed, _ := r.Rotate(context.Background()); changed {
		t.Fatal("rotated with more than half the lifetime left")
	}
	c.t = c.t.Add(2 * day) // 6 days in: 4 left of 10
	if changed, err := r.Rotate(context.Background()); err != nil || !changed {
		t.Fatalf("no new subkey with less than half the lifetime left: %v", err)
	}
	if n := len(r.Subkeys()); n != 2 {
		t.Fatalf("want two subkeys during the overlap, got %d", n)
	}
	if got, err := r.Decrypt(old); err != nil || string(got) != "old mail" {
		t.Fatalf("mail to the older subkey must still open: %v", err)
	}

	// The first subkey expires at day 10 and its secret part goes at day 20.
	c.t = start.Add(20*day + time.Hour)
	if _, err := r.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Decrypt(old); !errors.Is(err, ErrNotForRelay) {
		t.Fatalf("mail to a deleted subkey opened: %v", err)
	}
	reloaded, err := OpenRelayKey(context.Background(), st, "support@example.com", 10*day, c.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.Decrypt(old); !errors.Is(err, ErrNotForRelay) {
		t.Fatalf("the stored key still opens mail to a deleted subkey: %v", err)
	}
	for _, s := range reloaded.Subkeys() {
		if !c.t.Before(s.WipedAt) {
			t.Fatalf("subkey %s kept after its deletion time", s.ID)
		}
	}
}

func TestRelayKeyAutocryptHasFivePackets(t *testing.T) {
	r, _, c := newRelayKey(t)
	c.t = c.t.Add(6 * day)
	if _, err := r.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	v, err := r.Autocrypt("support@example.com")
	if err != nil {
		t.Fatal(err)
	}
	addr, data, ok := strings.Cut(v, "; keydata=")
	if !ok || addr != "addr=support@example.com" {
		t.Fatalf("header %q", v)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(data), ""))
	if err != nil {
		t.Fatal(err)
	}
	pr := packet.NewReader(bytes.NewReader(raw))
	n := 0
	for {
		if _, err := pr.Next(); err != nil {
			break
		}
		n++
	}
	if n != 5 {
		t.Fatalf("Autocrypt key data has %d packets, want 5", n)
	}
	if len(raw) > 10<<10 {
		t.Fatalf("key data is %d bytes", len(raw))
	}
}

func TestRelayKeyRefusesMailForOthers(t *testing.T) {
	r, _, c := newRelayKey(t)
	other := genKey(t, crypto.PGPWithProfile(profile.RFC4880()), "x@example.org")
	ct := encryptTo(t, public(t, other), "not for you", c.t)
	if _, err := r.Decrypt(ct); !errors.Is(err, ErrNotForRelay) {
		t.Fatalf("want ErrNotForRelay, got %v", err)
	}
}

func TestEncryptSignedVerifies(t *testing.T) {
	r, _, c := newRelayKey(t)
	cust := genKey(t, crypto.PGPWithProfile(profile.RFC4880()), "jane@customer.example")
	key, err := ParseKey(public(t, cust), c.t)
	if err != nil {
		t.Fatal(err)
	}
	h := map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}}
	_, body, err := r.EncryptSigned(key, "support@example.com", h, []byte("signed hello"), c.t)
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(body, []byte("-----BEGIN PGP MESSAGE-----"))
	end := bytes.Index(body, []byte("-----END PGP MESSAGE-----"))
	armored := body[start : end+len("-----END PGP MESSAGE-----")]
	cert, _ := r.Cert("support@example.com")
	relayPub, err := crypto.NewKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := crypto.PGP().Decryption().DecryptionKey(cust).VerificationKey(relayPub).VerifyTime(c.t.Unix()).New()
	if err != nil {
		t.Fatal(err)
	}
	res, err := dec.Decrypt(armored, crypto.Armor)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.SignatureError(); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if !bytes.Contains(res.Bytes(), []byte("signed hello")) {
		t.Fatalf("plain text %q", res.Bytes())
	}
}
