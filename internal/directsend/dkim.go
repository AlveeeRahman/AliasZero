package directsend

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// DKIM signs outgoing mail for the domain of its sender address with one
// key, published at Selector._domainkey.DOMAIN for each domain the relay
// sends from (RFC 6376).
type DKIM struct {
	Selector string
	Key      crypto.Signer
	// Next, when set, is the key a rotation moves to. Mail then carries a
	// second signature with it, so it verifies under either selector while
	// DNS and senders move over (RFC 6376 section 4.2). ARC uses
	// Key only.
	Next *DKIM
}

// signedHeaders are the fields a signature covers when the message has
// them, following RFC 6376 section 5.4.1. A TLS report must have its
// TLS-Report-Domain and TLS-Report-Submitter covered (RFC 8460 section
// 5.3). The fields in oversigned are listed once more than they appear
// (see sign), so one added later breaks the signature.
var signedHeaders = []string{
	"From", "Reply-To", "Subject", "Date", "To", "Cc", "Message-ID",
	"In-Reply-To", "References", "MIME-Version", "Content-Type",
	"Content-Transfer-Encoding", "Autocrypt", "List-Id", "List-Unsubscribe",
	"List-Unsubscribe-Post", "TLS-Report-Domain", "TLS-Report-Submitter",
	"Auto-Submitted",
}

// oversigned are the fields a replayer would add or add again to change
// what a reader sees: who it is from, who it was sent to, where replies go
// and what it is about. Each is signed once more than it appears, even when
// it is absent, so a copy of the field added later fails the check (RFC
// 6376 sections 5.4.2 and 8.15).
var oversigned = map[string]bool{"from": true, "reply-to": true, "subject": true, "to": true, "cc": true}

// sign returns raw with a DKIM-Signature header in front, signed for
// domain with relaxed header and body canonicalization (RFC 6376 section
// 3.4.2 and 3.4.4). raw must already use CRLF line ends and be ready to
// send unchanged.
//
// The field is built the way the ARC-Message-Signature is (see seal): the
// h= list gets a space after each colon, which RFC 6376 section 3.5 allows
// as folding white space, and the field is folded to lines of at most 78
// characters (RFC 5322 section 2.1.1) with foldField. The spaces are in
// the field before it is hashed, and relaxed canonicalization turns a fold
// back into that one space, so the signature covers what is sent. dkimpy
// writes h= the same way (" : " between names). Stalwart's mail-auth
// joins names with ":" and puts the fold before a name only where a line
// would pass 76 columns, which canonicalizes the same way.
func (d *DKIM) sign(domain string, raw []byte) ([]byte, error) {
	alg := "rsa-sha256"
	if _, ok := d.Key.Public().(ed25519.PublicKey); ok {
		alg = "ed25519-sha256" // RFC 8463 section 3
	}
	head, body := splitMessage(raw)
	fields := headerFields(head)
	present := map[string]int{}
	for _, f := range fields {
		present[f.lower]++
	}
	keys := []string{}
	for _, k := range signedHeaders {
		n := present[strings.ToLower(k)]
		if oversigned[strings.ToLower(k)] {
			n++
		}
		for i := 0; i < n; i++ {
			keys = append(keys, k)
		}
	}
	bh := sha256.Sum256(relaxedBody(body))
	sig := "DKIM-Signature: v=1; a=" + alg + "; c=relaxed/relaxed; d=" + domain +
		"; s=" + d.Selector + "; t=" + strconv.FormatInt(time.Now().Unix(), 10) +
		"; h=" + strings.Join(keys, ": ") +
		"; bh=" + base64.StdEncoding.EncodeToString(bh[:]) + "; b="
	var signed bytes.Buffer
	for _, f := range pick(fields, keys) {
		signed.WriteString(relaxedHeader(f.raw))
	}
	// RFC 6376 section 3.7: the signature field itself goes last, with an
	// empty b= and no final CRLF.
	signed.WriteString(strings.TrimSuffix(relaxedHeader(sig), "\r\n"))
	b, err := d.signDigest(signed.Bytes())
	if err != nil {
		return nil, fmt.Errorf("dkim sign: %w", err)
	}
	out := make([]byte, 0, len(raw)+512)
	out = append(out, foldField(sig+b)...)
	return append(out, raw...), nil
}

// LoadKey reads a PEM private key: PKCS #8 ("PRIVATE KEY", RSA or Ed25519)
// or PKCS #1 ("RSA PRIVATE KEY"). An RSA key must have at least 2048 bits,
// since RFC 8301 drops shorter ones.
func LoadKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block in the DKIM key file")
	}
	var key any
	switch blk.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	default:
		return nil, fmt.Errorf("the DKIM key file holds a %q block, not a private key", blk.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("DKIM key: %w", err)
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return nil, fmt.Errorf("the DKIM key has %d bits, use 2048 or more (RFC 8301)", k.N.BitLen())
		}
		return k, nil
	case ed25519.PrivateKey:
		return k, nil
	}
	return nil, errors.New("the DKIM key must be RSA or Ed25519")
}

// NewKey writes a new 2048-bit RSA key to path, readable only by its owner,
// and refuses to replace a file that is already there. RSA is used because
// not every receiving server checks Ed25519 signatures (RFC 8463) yet.
func NewKey(path string) (crypto.Signer, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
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
	return k, f.Close()
}

// Record is the TXT value to publish at SELECTOR._domainkey.DOMAIN for key.
func Record(key crypto.Signer) (string, error) {
	switch pub := key.Public().(type) {
	case *rsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return "", err
		}
		return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), nil
	case ed25519.PublicKey:
		return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub), nil
	}
	return "", errors.New("the DKIM key must be RSA or Ed25519")
}
