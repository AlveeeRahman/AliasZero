package pqc

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)

// The table must mean what Go means by each number, or a file written today
// would name the wrong algorithm.
func TestTheSuiteNumbersMatchGo(t *testing.T) {
	if got := hpke.MLKEM1024P384().ID(); got != 0x0051 {
		t.Fatalf("Go numbers ML-KEM-1024+P-384 as %#04x, the table and every envelope say 0x0051", got)
	}
	s := suites[DefaultSuite]
	if s.KDF.ID() != 0x0001 || s.AEAD.ID() != 0x0002 {
		t.Fatalf("want HKDF-SHA256 (0x0001) and AES-256-GCM (0x0002), got %#04x %#04x", s.KDF.ID(), s.AEAD.ID())
	}
	if signers[DefaultSigner].Params != mldsa.MLDSA87() {
		t.Fatal("the default signer is not ML-DSA-87")
	}
}

func recipient(t *testing.T) *RecipientKey {
	t.Helper()
	k, err := NewRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAnEnvelopeOpensOnlyWithTheOfflineKey(t *testing.T) {
	k := recipient(t)
	pubFile := k.Public().Marshal()
	pub, err := ParseRecipientPublic(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("aliaszero key ring v2\nindex 00\n")
	env, err := Seal(pub, PurposeRecovery, secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(env, secret) {
		t.Fatal("the plaintext is visible in the envelope")
	}
	privFile, _ := k.Marshal()
	k2, err := ParseRecipientKey(privFile)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(k2, PurposeRecovery, env)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open with the saved key: %q %v", got, err)
	}
	h, _ := ReadHeader(env)
	if h.KEM != 0x0051 || h.Purpose != PurposeRecovery || !h.Created.Equal(now) || h.RecipientID != pub.ID() {
		t.Fatalf("header: %+v", h)
	}

	if _, err := Open(recipient(t), PurposeRecovery, env); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("another key: want ErrWrongRecipient, got %v", err)
	}
	if _, err := Open(k, PurposeBackup, env); !errors.Is(err, ErrWrongPurpose) {
		t.Fatalf("other purpose: want ErrWrongPurpose, got %v", err)
	}
}

func TestAChangedEnvelopeIsRefused(t *testing.T) {
	k := recipient(t)
	env, _ := Seal(k.Public(), PurposeBackup, []byte("database"), now)
	h, _ := ReadHeader(env)
	for _, at := range []int{len(magic) + 1 + len(PurposeBackup) + 6 + 8 + 3, h.headerLen + 2, len(env) - 1} {
		bad := bytes.Clone(env)
		bad[at] ^= 1
		if _, err := Open(k, PurposeBackup, bad); err == nil {
			t.Fatalf("a flipped bit at %d opened", at)
		}
	}
	if _, err := Open(k, PurposeBackup, env[:len(env)-5]); err == nil {
		t.Fatal("a cut envelope opened")
	}
	if _, err := Open(k, PurposeBackup, []byte("AZPQ")); !errors.Is(err, ErrNotEnvelope) {
		t.Fatalf("want ErrNotEnvelope, got %v", err)
	}
}

// If the draft's number for the KEM changes, a file that names a number this
// build doesn't know must be refused by name, never guessed at.
func TestAnUnknownKEMNumberIsRefused(t *testing.T) {
	k := recipient(t)
	env, _ := Seal(k.Public(), PurposeBackup, []byte("x"), now)
	at := len(magic) + 1 + len(PurposeBackup)
	binary.BigEndian.PutUint16(env[at:], 0x0052)
	if _, err := Open(k, PurposeBackup, env); !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("want ErrUnknownSuite, got %v", err)
	}
	pub := k.Public().Marshal()
	pub = bytes.Replace(pub, []byte(" 0051 "), []byte(" 0052 "), 1)
	if _, err := ParseRecipientPublic(pub); !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("key file: want ErrUnknownSuite, got %v", err)
	}
}

func TestKeyFilesAreNotMixedUp(t *testing.T) {
	k := recipient(t)
	priv, _ := k.Marshal()
	if _, err := ParseRecipientPublic(priv); err == nil {
		t.Fatal("a private key file read as a public one")
	}
	s, _ := NewSigningKey()
	if _, err := ParseRecipientKey(s.Marshal()); err == nil {
		t.Fatal("a signing key read as a recovery key")
	}
}

func TestSignaturesVerifyOnlyForTheirKeyContextAndData(t *testing.T) {
	sk, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	vk, err := ParseVerifyKey(sk.Public().Marshal())
	if err != nil {
		t.Fatal(err)
	}
	sk2, _ := ParseSigningKey(sk.Marshal())
	if !sk2.Public().Equal(vk) {
		t.Fatal("the saved signing key is a different key")
	}
	data := []byte("SHA256SUMS contents\n")
	sig, err := sk.Sign(ContextRelease, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := vk.Verify(ContextRelease, data, sig); err != nil {
		t.Fatal(err)
	}
	if err := vk.Verify(ContextBackup, data, sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other context: %v", err)
	}
	if err := vk.Verify(ContextRelease, append(bytes.Clone(data), 'x'), sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("changed data: %v", err)
	}
	other, _ := NewSigningKey()
	if err := other.Public().Verify(ContextRelease, data, sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other key: %v", err)
	}
	bad := bytes.Clone(sig)
	bad[len(bad)-4] ^= 1
	if err := vk.Verify(ContextRelease, data, bad); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("changed signature: %v", err)
	}
}

func TestTheServerSigningKeyComesBackFromItsSeed(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	a, _ := SigningKeyFromSeed(seed)
	b, _ := SigningKeyFromSeed(seed)
	if !a.Public().Equal(b.Public()) {
		t.Fatal("one seed gave two keys")
	}
	if len(a.Public().pk.Bytes()) != 2592 {
		t.Fatalf("ML-DSA-87 public keys are 2592 bytes, got %d", len(a.Public().pk.Bytes()))
	}
}
