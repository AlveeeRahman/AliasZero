package aliaszero

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"
)

// MaxClockSkew is how far apart, in seconds, the signer's clock and the
// relay's clock may be. The relay refuses an older or newer timestamp.
const MaxClockSkew = 300

// Sign returns the hex HMAC-SHA256 the relay expects in X-AliasZero-Signature.
// It signs "<ts>\n<from>\n<to>\n<sha256 hex of body>" with the shared secret,
// the same format the Go server, the Cloudflare Worker and the other clients use.
func Sign(secret, ts, envelopeFrom, envelopeTo string, body []byte) string {
	sum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + envelopeFrom + "\n" + envelopeTo + "\n" + hex.EncodeToString(sum[:])))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature checks a signature the way the relay does, including the
// five minute clock window. It is useful in tests and in your own receivers.
func VerifySignature(secret, ts, envelopeFrom, envelopeTo, signature string, body []byte, now time.Time) bool {
	// The timestamp is 1 to 20 ASCII digits and the signature lower-case
	// hex of the right length, as every client and the server check them.
	if envelopeTo == "" || ts == "" || len(ts) > 20 || len(signature) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(signature); i++ {
		if c := signature[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	for _, r := range ts {
		if r < '0' || r > '9' {
			return false
		}
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	if d := now.Unix() - t; d > MaxClockSkew || d < -MaxClockSkew {
		return false
	}
	want := Sign(secret, ts, envelopeFrom, envelopeTo, body)
	return hmac.Equal([]byte(want), []byte(signature))
}
