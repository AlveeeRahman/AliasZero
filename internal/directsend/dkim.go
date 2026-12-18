package directsend

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/textproto"
	"os"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

// DKIM signs outgoing mail for the domain of its sender address with one
// key, published at Selector._domainkey.DOMAIN for each domain the relay
// sends from (RFC 6376).
type DKIM struct {
	Selector string
	Key      crypto.Signer
	// Next, when set, is the key a rotation moves to. Mail then carries a
	// second signature with it, so it verifies under either selector while
	// DNS and senders move over (RFC 6376 sections 5.2 and 5.4). ARC uses
	// Key only.
	Next *DKIM
}

// signedHeaders are the fields a signature covers when the message has
// them, following RFC 6376 section 5.4.1. From is listed once more than it
// appears (see sign), so a From added later breaks the signature.
var signedHeaders = []string{
	"From", "Reply-To", "Subject", "Date", "To", "Cc", "Message-ID",
	"In-Reply-To", "References", "MIME-Version", "Content-Type",
	"Content-Transfer-Encoding", "Autocrypt", "List-Id", "List-Unsubscribe",
	"List-Unsubscribe-Post",
}

// sign returns raw with a DKIM-Signature header in front, signed for
// domain with relaxed header and body canonicalization. raw must already
// use CRLF line ends and be ready to send unchanged.
func (d *DKIM) sign(domain string, raw []byte) ([]byte, error) {
	present := headerNames(raw)
	keys := []string{}
	for _, k := range signedHeaders {
		for range present[strings.ToLower(k)] {
			keys = append(keys, k)
		}
	}
	keys = append(keys, "From")
	var out bytes.Buffer
	err := dkim.Sign(&out, bytes.NewReader(raw), &dkim.SignOptions{
		Domain:                 domain,
		Selector:               d.Selector,
		Signer:                 d.Key,
		Hash:                   crypto.SHA256,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
		HeaderKeys:             keys,
	})
	if err != nil {
		return nil, fmt.Errorf("dkim sign: %w", err)
	}
	return out.Bytes(), nil
}

// headerNames counts the header fields of raw by lower-case name.
func headerNames(raw []byte) map[string][]struct{} {
	head := raw
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		head = raw[:i+2]
	}
	n := map[string][]struct{}{}
	for _, line := range bytes.Split(head, []byte("\r\n")) {
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if k, _, ok := bytes.Cut(line, []byte(":")); ok {
			name := strings.ToLower(textproto.TrimString(string(k)))
			n[name] = append(n[name], struct{}{})
		}
	}
	return n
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
