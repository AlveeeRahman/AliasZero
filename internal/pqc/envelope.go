package pqc

import (
	"bytes"
	"crypto/hpke"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
)

// RecipientKey is the offline private key that opens envelopes.
type RecipientKey struct {
	id   uint16
	priv hpke.PrivateKey
}

// RecipientPublic is the public half, the only part a server holds.
type RecipientPublic struct {
	id  uint16
	pub hpke.PublicKey
}

// NewRecipientKey makes a recipient key with the default suite.
func NewRecipientKey() (*RecipientKey, error) {
	s, _ := suite(DefaultSuite)
	k, err := s.KEM.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &RecipientKey{id: DefaultSuite, priv: k}, nil
}

// Public returns the public half.
func (k *RecipientKey) Public() *RecipientPublic {
	return &RecipientPublic{id: k.id, pub: k.priv.PublicKey()}
}

// Marshal returns the private key file.
func (k *RecipientKey) Marshal() ([]byte, error) {
	b, err := k.priv.Bytes()
	if err != nil {
		return nil, err
	}
	return encodeKeyFile("recovery-private", k.id, b), nil
}

// ParseRecipientKey reads a private key file.
func ParseRecipientKey(data []byte) (*RecipientKey, error) {
	id, raw, err := decodeKeyFile("recovery-private", data)
	if err != nil {
		return nil, err
	}
	s, err := suite(id)
	if err != nil {
		return nil, err
	}
	k, err := s.KEM.NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("pqc: recovery private key: %w", err)
	}
	return &RecipientKey{id: id, priv: k}, nil
}

// Marshal returns the public key file.
func (p *RecipientPublic) Marshal() []byte {
	return encodeKeyFile("recovery-public", p.id, p.pub.Bytes())
}

// ID is the short hex name of the key, printed by the commands so an
// operator can tell keys apart.
func (p *RecipientPublic) ID() string { return hex.EncodeToString(keyID(p.id, p.pub.Bytes())) }

// ParseRecipientPublic reads a public key file.
func ParseRecipientPublic(data []byte) (*RecipientPublic, error) {
	id, raw, err := decodeKeyFile("recovery-public", data)
	if err != nil {
		return nil, err
	}
	s, err := suite(id)
	if err != nil {
		return nil, err
	}
	pk, err := s.KEM.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("pqc: recovery public key: %w", err)
	}
	return &RecipientPublic{id: id, pub: pk}, nil
}

// Envelope layout. Every field up to the ciphertext is the header, and the
// whole header is the AES-GCM additional data, so changing any of it makes
// Open fail.
//
//	"AZPQ" 0x01
//	purpose length (1 byte), purpose
//	KEM, KDF, AEAD numbers (2 bytes each)
//	recipient key id (8 bytes)
//	created, Unix seconds (8 bytes)
//	enc length (2 bytes), enc
//	ciphertext
var magic = []byte("AZPQ\x01")

// Purposes. The purpose is in the header and in the HPKE info string, so an
// envelope made for one use can't be passed off as another.
const (
	PurposeBackup   = "backup"
	PurposeRecovery = "recovery"
	PurposeSafeCopy = "safe-copy"
)

// Errors from Open.
var (
	ErrNotEnvelope    = errors.New("pqc: not an aliaszero envelope")
	ErrWrongPurpose   = errors.New("pqc: envelope was made for another use")
	ErrWrongRecipient = errors.New("pqc: envelope was made for another recovery key")
	ErrOpen           = errors.New("pqc: envelope does not open, it was changed or the key is wrong")
)

func info(purpose string) []byte { return []byte("aliaszero " + purpose + " v1") }

// Seal wraps plaintext to the recipient's public key.
func Seal(to *RecipientPublic, purpose string, plaintext []byte, now time.Time) ([]byte, error) {
	if len(purpose) == 0 || len(purpose) > 255 {
		return nil, errors.New("pqc: purpose must be 1 to 255 bytes")
	}
	s, err := suite(to.id)
	if err != nil {
		return nil, err
	}
	enc, sender, err := hpke.NewSender(to.pub, s.KDF, s.AEAD, info(purpose))
	if err != nil {
		return nil, err
	}
	var h bytes.Buffer
	h.Write(magic)
	h.WriteByte(byte(len(purpose)))
	h.WriteString(purpose)
	binary.Write(&h, binary.BigEndian, [3]uint16{s.KEM.ID(), s.KDF.ID(), s.AEAD.ID()})
	h.Write(keyID(to.id, to.pub.Bytes()))
	binary.Write(&h, binary.BigEndian, now.Unix())
	binary.Write(&h, binary.BigEndian, uint16(len(enc)))
	h.Write(enc)
	ct, err := sender.Seal(h.Bytes(), plaintext)
	if err != nil {
		return nil, err
	}
	return append(h.Bytes(), ct...), nil
}

// Header is what an envelope says about itself before it is opened.
type Header struct {
	Purpose        string
	KEM, KDF, AEAD uint16
	RecipientID    string
	Created        time.Time
	enc            []byte
	headerLen      int
}

// ReadHeader parses the header without opening the envelope.
func ReadHeader(env []byte) (Header, error) {
	r := bytes.NewReader(env)
	m := make([]byte, len(magic))
	if _, err := io.ReadFull(r, m); err != nil || !bytes.Equal(m, magic) {
		return Header{}, ErrNotEnvelope
	}
	var h Header
	pl, err := r.ReadByte()
	if err != nil {
		return Header{}, ErrNotEnvelope
	}
	p := make([]byte, pl)
	var ids [3]uint16
	rid := make([]byte, 8)
	var created int64
	var el uint16
	if _, err := io.ReadFull(r, p); err != nil {
		return Header{}, ErrNotEnvelope
	}
	if binary.Read(r, binary.BigEndian, &ids) != nil {
		return Header{}, ErrNotEnvelope
	}
	if _, err := io.ReadFull(r, rid); err != nil {
		return Header{}, ErrNotEnvelope
	}
	if binary.Read(r, binary.BigEndian, &created) != nil || binary.Read(r, binary.BigEndian, &el) != nil {
		return Header{}, ErrNotEnvelope
	}
	enc := make([]byte, el)
	if _, err := io.ReadFull(r, enc); err != nil {
		return Header{}, ErrNotEnvelope
	}
	h.Purpose = string(p)
	h.KEM, h.KDF, h.AEAD = ids[0], ids[1], ids[2]
	h.RecipientID = hex.EncodeToString(rid)
	h.Created = time.Unix(created, 0).UTC()
	h.enc = enc
	h.headerLen = len(env) - r.Len()
	return h, nil
}

// Open unwraps an envelope made for purpose with the recipient's private key.
func Open(k *RecipientKey, purpose string, env []byte) ([]byte, error) {
	h, err := ReadHeader(env)
	if err != nil {
		return nil, err
	}
	if h.Purpose != purpose {
		return nil, fmt.Errorf("%w: made for %q, opened as %q", ErrWrongPurpose, h.Purpose, purpose)
	}
	s, err := suite(h.KEM)
	if err != nil {
		return nil, err
	}
	if s.KDF.ID() != h.KDF || s.AEAD.ID() != h.AEAD {
		return nil, fmt.Errorf("%w: KDF %#04x, AEAD %#04x", ErrUnknownSuite, h.KDF, h.AEAD)
	}
	if h.KEM != k.id {
		return nil, ErrWrongRecipient
	}
	if want := k.Public().ID(); h.RecipientID != want {
		return nil, fmt.Errorf("%w: made for %s, this key is %s", ErrWrongRecipient, h.RecipientID, want)
	}
	rcpt, err := hpke.NewRecipient(h.enc, k.priv, s.KDF, s.AEAD, info(purpose))
	if err != nil {
		return nil, ErrOpen
	}
	pt, err := rcpt.Open(env[:h.headerLen], env[h.headerLen:])
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}
