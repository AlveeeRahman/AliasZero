// Package pgp encrypts relayed mail with OpenPGP, as PGP/MIME (RFC 3156).
// It is off unless the settings turn it on. Two things can be on:
//
//   - forwards to the owner, encrypted to a public key the owner gives;
//   - replies to customers, encrypted to a key found through the customer's
//     Web Key Directory (draft-koch-openpgp-webkey-service).
//
// Only version 4 keys are used, because every OpenPGP mail app reads them.
// When a key can't be used, the caller sends the message as plain mail and
// logs why: encryption never stops normal mail.
package pgp

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/textproto"
	"os"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// MaxKeySize is the largest key file or WKD answer read, in bytes.
const MaxKeySize = 256 << 10

// Key is a public key that can encrypt.
type Key struct{ k *crypto.Key }

// Fingerprint is the key's fingerprint in hex.
func (k *Key) Fingerprint() string { return strings.ToUpper(k.k.GetFingerprint()) }

// Usable reports why the key can't encrypt at t, or nil when it can.
func (k *Key) Usable(t time.Time) error {
	switch {
	case k.k.IsRevoked(t.Unix()):
		return errors.New("the key is revoked")
	case k.k.IsExpired(t.Unix()):
		return errors.New("the key has expired")
	case !k.k.CanEncrypt(t.Unix()):
		return errors.New("the key has no subkey that can encrypt")
	}
	return nil
}

// Expires is when the key used for encryption stops working, or the zero
// time if neither it nor the primary key has an end date.
func (k *Key) Expires(now time.Time) time.Time {
	ek, ok := k.k.GetEntity().EncryptionKey(now, nil)
	if !ok {
		return now
	}
	end := func(created time.Time, sig *packet.Signature) time.Time {
		if sig == nil || sig.KeyLifetimeSecs == nil || *sig.KeyLifetimeSecs == 0 {
			return time.Time{}
		}
		return created.Add(time.Duration(*sig.KeyLifetimeSecs) * time.Second)
	}
	sub := end(ek.PublicKey.CreationTime, ek.SelfSignature)
	pri := end(ek.Entity.PrimaryKey.CreationTime, ek.PrimarySelfSignature)
	switch {
	case sub.IsZero():
		return pri
	case pri.IsZero() || sub.Before(pri):
		return sub
	}
	return pri
}

// ParseKey reads one public key, armored or binary. A private key is
// refused: the server never needs one, so finding one means it was copied
// by mistake.
func ParseKey(data []byte, now time.Time) (*Key, error) {
	if len(data) > MaxKeySize {
		return nil, fmt.Errorf("the key is larger than %d bytes", MaxKeySize)
	}
	var (
		k   *crypto.Key
		err error
	)
	if bytes.Contains(data, []byte("-----BEGIN PGP")) {
		k, err = crypto.NewKeyFromArmored(string(data))
	} else {
		k, err = crypto.NewKey(data)
	}
	if err != nil {
		return nil, fmt.Errorf("not an OpenPGP public key: %w", err)
	}
	if k.IsPrivate() {
		return nil, errors.New("this is a private key, give the server only the public key (gpg --export --armor)")
	}
	if v := k.GetVersion(); v != 4 {
		return nil, fmt.Errorf("this is a version %d key, use a version 4 key so every mail app can read the mail", v)
	}
	key := &Key{k}
	if err := key.Usable(now); err != nil {
		return nil, err
	}
	return key, nil
}

// LoadKeyFile reads a public key from a file.
func LoadKeyFile(path string, now time.Time) (*Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKey(data, now)
}

// Encrypted reports whether a message is already encrypted (PGP/MIME,
// inline PGP or S/MIME), so it must not be wrapped again.
func Encrypted(h textproto.MIMEHeader, body []byte) bool {
	mt, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
	switch {
	case mt == "multipart/encrypted":
		return true
	case mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime":
		return params["smime-type"] != "signed-data"
	}
	return inlineArmor(body)
}

// inlineArmor reports whether body holds an inline PGP message: the armor
// line alone on its line, as mail apps write it. A block quoted in a reply
// ("> -----BEGIN PGP MESSAGE-----") or inside an HTML line is not one, so a
// plain reply that quotes an earlier encrypted mail still goes out.
func inlineArmor(body []byte) bool {
	const armor = "-----BEGIN PGP MESSAGE-----"
	for rest := body; len(rest) > 0; {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		if string(bytes.TrimRight(line, " \t\r")) == armor {
			return true
		}
	}
	return false
}

// innerHeaders are the content headers that go inside the encrypted part.
var innerHeaders = []string{"Content-Type", "Content-Transfer-Encoding", "Content-Language", "Content-Disposition"}

// Encrypt wraps a message's content in PGP/MIME for key. h holds the
// content headers of the message, body its body. It returns the new
// content headers and body. Subject, From and To stay outside, readable by
// every server on the way, as in all PGP/MIME mail.
func Encrypt(key *Key, h textproto.MIMEHeader, body []byte, now time.Time) (textproto.MIMEHeader, []byte, error) {
	return encrypt(key, nil, h, body, now)
}

// encrypt is Encrypt, signed by signer when it is not nil.
func encrypt(key *Key, signer *crypto.Key, h textproto.MIMEHeader, body []byte, now time.Time) (textproto.MIMEHeader, []byte, error) {
	if err := key.Usable(now); err != nil {
		return nil, nil, err
	}
	var inner bytes.Buffer
	wrote := false
	for _, k := range innerHeaders {
		for _, v := range h.Values(k) {
			inner.WriteString(k + ": " + strings.NewReplacer("\r", " ", "\n", " ").Replace(v) + "\r\n")
			wrote = true
		}
	}
	if !wrote {
		inner.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	}
	inner.WriteString("\r\n")
	inner.Write(body)

	b := crypto.PGP().Encryption().Recipient(key.k).EncryptionTime(now.Unix())
	if signer != nil {
		b = b.SigningKey(signer).SignTime(now.Unix())
	}
	enc, err := b.New()
	if err != nil {
		return nil, nil, err
	}
	msg, err := enc.Encrypt(inner.Bytes())
	if err != nil {
		return nil, nil, err
	}
	armored, err := msg.ArmorBytes()
	if err != nil {
		return nil, nil, err
	}
	armored = bytes.ReplaceAll(bytes.ReplaceAll(armored, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))

	rnd := make([]byte, 12)
	_, _ = rand.Read(rnd)
	boundary := "aliaszero-pgp-" + hex.EncodeToString(rnd)
	var out bytes.Buffer
	out.WriteString("This is an OpenPGP/MIME encrypted message (RFC 3156).\r\n")
	out.WriteString("--" + boundary + "\r\n")
	out.WriteString("Content-Type: application/pgp-encrypted\r\n")
	out.WriteString("Content-Description: PGP/MIME version identification\r\n\r\n")
	out.WriteString("Version: 1\r\n\r\n")
	out.WriteString("--" + boundary + "\r\n")
	out.WriteString("Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n")
	out.WriteString("Content-Description: OpenPGP encrypted message\r\n")
	out.WriteString("Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n")
	out.Write(armored)
	if !bytes.HasSuffix(armored, []byte("\r\n")) {
		out.WriteString("\r\n")
	}
	out.WriteString("--" + boundary + "--\r\n")

	nh := textproto.MIMEHeader{}
	nh.Set("Mime-Version", "1.0")
	nh.Set("Content-Type", `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="`+boundary+`"`)
	return nh, out.Bytes(), nil
}
