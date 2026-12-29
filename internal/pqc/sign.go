package pqc

import (
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Signature contexts. ML-DSA (FIPS 204) binds a context string into every
// signature, so a backup signature never verifies as a release signature.
const (
	ContextBackup   = "aliaszero backup v1"
	ContextRecovery = "aliaszero recovery v1"
	ContextRelease  = "aliaszero release v1"
	ContextSafeCopy = "aliaszero safe copy v1"
)

// SigningKey is an ML-DSA private key, kept as its 32 byte seed.
type SigningKey struct {
	alg uint16
	sk  *mldsa.PrivateKey
}

// VerifyKey is the public half.
type VerifyKey struct {
	alg uint16
	pk  *mldsa.PublicKey
}

// NewSigningKey makes a key with the default algorithm.
func NewSigningKey() (*SigningKey, error) {
	a, _ := signer(DefaultSigner)
	sk, err := mldsa.GenerateKey(a.Params)
	if err != nil {
		return nil, err
	}
	return &SigningKey{alg: DefaultSigner, sk: sk}, nil
}

// SigningKeyFromSeed rebuilds the default algorithm's key from a 32 byte
// seed, as kept in the server's key ring.
func SigningKeyFromSeed(seed []byte) (*SigningKey, error) {
	a, _ := signer(DefaultSigner)
	sk, err := mldsa.NewPrivateKey(a.Params, seed)
	if err != nil {
		return nil, err
	}
	return &SigningKey{alg: DefaultSigner, sk: sk}, nil
}

// Public returns the verify key.
func (k *SigningKey) Public() *VerifyKey { return &VerifyKey{alg: k.alg, pk: k.sk.PublicKey()} }

// Marshal returns the private key file.
func (k *SigningKey) Marshal() []byte { return encodeKeyFile("signing-private", k.alg, k.sk.Bytes()) }

// ParseSigningKey reads a private key file.
func ParseSigningKey(data []byte) (*SigningKey, error) {
	alg, raw, err := decodeKeyFile("signing-private", data)
	if err != nil {
		return nil, err
	}
	a, err := signer(alg)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(a.Params, raw)
	if err != nil {
		return nil, fmt.Errorf("pqc: signing private key: %w", err)
	}
	return &SigningKey{alg: alg, sk: sk}, nil
}

// Marshal returns the public key file.
func (v *VerifyKey) Marshal() []byte { return encodeKeyFile("signing-public", v.alg, v.pk.Bytes()) }

// ID is the short hex name of the key.
func (v *VerifyKey) ID() string { return hex.EncodeToString(keyID(v.alg, v.pk.Bytes())) }

// Equal reports whether two verify keys are the same key.
func (v *VerifyKey) Equal(o *VerifyKey) bool { return v.alg == o.alg && v.pk.Equal(o.pk) }

// ParseVerifyKey reads a public key file.
func ParseVerifyKey(data []byte) (*VerifyKey, error) {
	alg, raw, err := decodeKeyFile("signing-public", data)
	if err != nil {
		return nil, err
	}
	a, err := signer(alg)
	if err != nil {
		return nil, err
	}
	pk, err := mldsa.NewPublicKey(a.Params, raw)
	if err != nil {
		return nil, fmt.Errorf("pqc: signing public key: %w", err)
	}
	return &VerifyKey{alg: alg, pk: pk}, nil
}

// A signature file is three lines: a header with the algorithm number, the
// id of the key that signed, and the signature in base64. The signed message
// is the SHA-512 digest of the file, so a large backup is hashed once and the
// signature stays small. This is plain ML-DSA over a digest, not the
// HashML-DSA variant of FIPS 204.
//
//	aliaszero signature 0087 v1
//	key <id>
//	<base64>

// ErrBadSignature is returned when a signature does not verify.
var ErrBadSignature = errors.New("pqc: signature does not verify")

// Sign signs data under context and returns a signature file.
func (k *SigningKey) Sign(context string, data []byte) ([]byte, error) {
	d := sha512.Sum512(data)
	sig, err := k.sk.Sign(nil, d[:], &mldsa.Options{Context: context})
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("aliaszero signature %04x v1\nkey %s\n%s\n", k.alg, k.Public().ID(), base64.StdEncoding.EncodeToString(sig))), nil
}

// Verify checks a signature file over data under context. The context is
// the caller's, never read from the file.
func (v *VerifyKey) Verify(context string, data, sigFile []byte) error {
	lines := strings.Split(strings.TrimSpace(string(sigFile)), "\n")
	if len(lines) != 3 {
		return fmt.Errorf("%w: not an aliaszero signature file", ErrBadSignature)
	}
	var alg uint16
	var ver string
	if n, _ := fmt.Sscanf(strings.TrimSpace(lines[0]), "aliaszero signature %04x %s", &alg, &ver); n != 2 || ver != "v1" {
		return fmt.Errorf("%w: not an aliaszero signature file", ErrBadSignature)
	}
	if alg != v.alg {
		return fmt.Errorf("%w: made with algorithm %#04x, this key is %#04x", ErrBadSignature, alg, v.alg)
	}
	if id := strings.TrimPrefix(strings.TrimSpace(lines[1]), "key "); id != v.ID() {
		return fmt.Errorf("%w: signed by key %s, checked against %s", ErrBadSignature, id, v.ID())
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[2]))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	d := sha512.Sum512(data)
	if err := mldsa.Verify(v.pk, d[:], sig, &mldsa.Options{Context: context}); err != nil {
		return ErrBadSignature
	}
	return nil
}
