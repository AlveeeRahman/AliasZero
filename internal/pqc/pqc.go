// Package pqc holds AliasZero's post-quantum pieces: sealed envelopes that
// wrap backups and the recovery copy of the data key to an offline key, and
// signatures for backups and releases.
//
// Envelopes use HPKE (RFC 9180) from Go's crypto/hpke with the hybrid KEM
// ML-KEM-1024 + P-384, HKDF-SHA256 and AES-256-GCM. Signatures use ML-DSA-87
// (FIPS 204) from crypto/mldsa. Both come from the Go standard library.
//
// Every algorithm is named by its number in a table (suites, signers), and
// every file carries that number. A later suite is one more table row, and
// files written today still open.
package pqc

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Suite is one HPKE ciphersuite an envelope can use.
type Suite struct {
	Name string
	KEM  hpke.KEM
	KDF  hpke.KDF
	AEAD hpke.AEAD
}

// KEM ID 0x0051 is MLKEM1024-P384 in the IANA HPKE registry, which cites
// draft-ietf-hpke-pq. That draft is not an RFC yet, so the way the two keys
// are combined could still change, possibly under a new number. Envelopes
// record the number they were made with, and this table keeps the meaning of
// every number that ever went into a file. A changed KEM gets a row of its
// own, and 0x0051 stays readable as long as Go's crypto/hpke still offers it.
const kemMLKEM1024P384 = 0x0051

var suites = map[uint16]Suite{
	kemMLKEM1024P384: {Name: "ML-KEM-1024+P-384", KEM: hpke.MLKEM1024P384(), KDF: hpke.HKDFSHA256(), AEAD: hpke.AES256GCM()},
}

// DefaultSuite is the KEM number new keys and envelopes use.
const DefaultSuite uint16 = kemMLKEM1024P384

// ErrUnknownSuite is returned for a key or envelope whose algorithm number
// this build does not know.
var ErrUnknownSuite = errors.New("pqc: unknown algorithm number")

func suite(id uint16) (Suite, error) {
	s, ok := suites[id]
	if !ok {
		return Suite{}, fmt.Errorf("%w %#04x", ErrUnknownSuite, id)
	}
	return s, nil
}

// SignerAlg is one signature algorithm a signature file can name.
type SignerAlg struct {
	Name   string
	Params mldsa.Parameters
}

const algMLDSA87 = 0x0087

var signers = map[uint16]SignerAlg{
	algMLDSA87: {Name: "ML-DSA-87", Params: mldsa.MLDSA87()},
}

// DefaultSigner is the algorithm number new signing keys use.
const DefaultSigner uint16 = algMLDSA87

func signer(id uint16) (SignerAlg, error) {
	s, ok := signers[id]
	if !ok {
		return SignerAlg{}, fmt.Errorf("%w %#04x", ErrUnknownSuite, id)
	}
	return s, nil
}

// keyID is the short name of a public key: the first 8 bytes of its SHA-256,
// with the algorithm number in front so two algorithms never share a name.
func keyID(alg uint16, pub []byte) []byte {
	h := sha256.New()
	h.Write([]byte{byte(alg >> 8), byte(alg)})
	h.Write(pub)
	return h.Sum(nil)[:8]
}

// Key files are two lines: a header naming what the file holds, its
// algorithm number and a version, then the key in base64.
//
//	aliaszero recovery-private 0051 v1
//	<base64>
func encodeKeyFile(kind string, alg uint16, key []byte) []byte {
	return []byte(fmt.Sprintf("aliaszero %s %04x v1\n%s\n", kind, alg, base64.StdEncoding.EncodeToString(key)))
}

func decodeKeyFile(want string, data []byte) (uint16, []byte, error) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		return 0, nil, fmt.Errorf("pqc: not an aliaszero %s key file", want)
	}
	var kind string
	var alg uint16
	var ver string
	if n, _ := fmt.Sscanf(strings.TrimSpace(lines[0]), "aliaszero %s %04x %s", &kind, &alg, &ver); n != 3 || ver != "v1" {
		return 0, nil, fmt.Errorf("pqc: not an aliaszero %s key file", want)
	}
	if kind != want {
		return 0, nil, fmt.Errorf("pqc: this is a %s key file, not a %s one", kind, want)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil {
		return 0, nil, fmt.Errorf("pqc: %s key file: %w", want, err)
	}
	return alg, key, nil
}
