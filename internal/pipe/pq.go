package pipe

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/line"
)

// Since 2.1.0 every signature in the owner pipe is a pair: the Ed25519 Line
// key and an ML-DSA-65 key (FIPS 204). A forger then has to break both, so
// the signatures stay sound if a quantum computer breaks Ed25519.
//
// The ML-DSA key is derived from the Line key's seed with HKDF-SHA256, so
// there is no second key file to keep: the Line key file stays the one
// secret, as in 2.0.
//
// Older readers ignore the new lines (unknown policy keys and inner header
// keys were always skipped), so 2.0 servers still read 2.1.0 policies and
// open 2.1.0 mail. A 2.1.0 reader that finds a pq-key in a policy checks
// every ML-DSA signature, and refuses the policy, or the mail, if one is
// missing or wrong.

// PQParams is the ML-DSA parameter set: ML-DSA-65, NIST security category
// 3, the same category as the ML-KEM-768 hybrid that seals the mail.
var PQParams = mldsa.MLDSA65

const pqName = "mldsa65"

// pqContext separates these signatures from any other use of the key.
var pqContext = &mldsa.Options{Context: "aliaszero pipe v1"}

// PQKey is the ML-DSA key that belongs to a Line key. It is the key the
// Line listener's ML-DSA certificate is made from, so the pq-key a policy
// publishes also pins the Line handshake (ALPN2).
func PQKey(lineKey ed25519.PrivateKey) (*mldsa.PrivateKey, error) {
	return line.PQKey(lineKey)
}

func pqSign(k *mldsa.PrivateKey, msg []byte) []byte {
	// Deterministic signing (FIPS 204 allows it), so the same policy always
	// makes the same file and the TXT id only changes when the keys do.
	sig, err := k.SignDeterministic(msg, pqContext)
	if err != nil {
		// Signing fails only for a bad context length, which is fixed above.
		panic(err)
	}
	return sig
}

// pqSignHedged signs with fresh randomness, the default FIPS 204 mode. Each
// sealed message is signed this way: the deterministic mode is open to fault
// attacks (draft-connolly-cfrg-ml-dsa-security-considerations, section
// 3.2.1), and a message has no reason to sign the same twice. The policy
// file keeps the deterministic mode above so its TXT id stays the same
// between daily rewrites.
func pqSignHedged(k *mldsa.PrivateKey, msg []byte) []byte {
	sig, err := k.Sign(nil, msg, pqContext)
	if err != nil {
		// Signing fails only for a bad context length, which is fixed above.
		panic(err)
	}
	return sig
}

func pqVerify(pk *mldsa.PublicKey, msg, sig []byte) bool {
	return pk != nil && len(sig) > 0 && mldsa.Verify(pk, msg, sig, pqContext) == nil
}

// pqKeyMessage is what both keys sign to bind the ML-DSA key to the domain
// and the Line key.
func pqKeyMessage(domain string, lineKey ed25519.PublicKey, pq *mldsa.PublicKey) []byte {
	return fmt.Appendf(nil, "aliaszero pq-key v1\n%s\n%s\n%s\n%s\n", strings.ToLower(domain),
		base64.StdEncoding.EncodeToString(lineKey), pqName, base64.StdEncoding.EncodeToString(pq.Bytes()))
}
