package line

import (
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

// Identity is this instance's Line key and the self-signed certificate made
// from it. Peers trust the key by its pin, not by the certificate's names.
//
// Since 2.1.0 an identity also has an ML-DSA-65 key (FIPS 204), derived from
// the Line key's seed, and a second certificate made from it. A server shows
// that certificate to a 2.1.0 client that asks for ALPN2, so the handshake is
// signed with a post-quantum key as well as keyed with ML-KEM. 2.0 clients
// ask for ALPN and get the Ed25519 certificate, as before.
type Identity struct {
	Key  ed25519.PrivateKey
	Cert tls.Certificate
	Pin  string

	PQ     *mldsa.PrivateKey
	PQCert tls.Certificate
	PQPin  string
}

// PQKey is the ML-DSA-65 key that belongs to a Line key. The owner pipe's
// pq-key line publishes its public half.
func PQKey(lineKey ed25519.PrivateKey) (*mldsa.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, lineKey.Seed(), nil, "aliaszero line ml-dsa-65 v1", mldsa.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
}

// PQPinOf is the pin of an ML-DSA public key, in the same form as Pin.
func PQPinOf(pk *mldsa.PublicKey) (string, error) {
	spki, err := x509.MarshalPKIXPublicKey(pk)
	if err != nil {
		return "", err
	}
	return Pin(spki), nil
}

// Pin is the SHA-256 of a public key's SubjectPublicKeyInfo, written as
// "sha256/" and base64 (the form HPKP used in RFC 7469).
func Pin(spki []byte) string {
	sum := sha256.Sum256(spki)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
}

// ValidPin reports whether s has the form Pin returns.
func ValidPin(s string) bool {
	b, ok := strings.CutPrefix(s, "sha256/")
	if !ok {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(b)
	return err == nil && len(raw) == sha256.Size
}

// NewIdentity makes an identity from a key. The certificate is valid for
// ten years: it carries no names anyone relies on, and the key, not the
// certificate, is what peers pin.
func NewIdentity(key ed25519.PrivateKey) (*Identity, error) {
	der, err := selfSigned(key.Public(), key)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	pq, err := PQKey(key)
	if err != nil {
		return nil, err
	}
	pqDER, err := selfSigned(pq.Public(), pq)
	if err != nil {
		return nil, err
	}
	pqPin, err := PQPinOf(pq.PublicKey())
	if err != nil {
		return nil, err
	}
	return &Identity{
		Key:    key,
		Cert:   tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		Pin:    Pin(spki),
		PQ:     pq,
		PQCert: tls.Certificate{Certificate: [][]byte{pqDER}, PrivateKey: pq},
		PQPin:  pqPin,
	}, nil
}

func selfSigned(pub any, signer crypto.Signer) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "aliaszero-line"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
}

// GenerateKeyFile writes a new Ed25519 key to path, readable only by its
// owner. It refuses to overwrite a key that is already there.
func GenerateKeyFile(path string) (*Identity, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return NewIdentity(key)
}

// LoadKeyFile reads a key written by GenerateKeyFile. A key file other users
// can read is refused.
func LoadKeyFile(path string) (*Identity, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("line key %s can be read by other users (mode %v), run: chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("line key: not a PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("line key: %w", err)
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("line key: not an Ed25519 key")
	}
	return NewIdentity(key)
}

// pinOf returns the pin of the leaf certificate a peer presented.
func pinOf(rawCerts [][]byte) (string, error) {
	if len(rawCerts) == 0 {
		return "", errors.New("line: peer sent no certificate")
	}
	c, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", err
	}
	return Pin(c.RawSubjectPublicKeyInfo), nil
}
