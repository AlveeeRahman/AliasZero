package pipe

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"mime"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// A sealed message is an ordinary MIME message whose one body part is the
// envelope. Its headers say only who it is from and to, so SMTP relays and
// mail hosts can route it, and nothing about the subject or the content:
//
//	From: support@a.example
//	To: support@b.example
//	Subject: Sealed message
//	AliasZero-Sealed: 1
//	Content-Type: application/aliaszero-sealed
//	Content-Transfer-Encoding: base64
//
// The envelope inside:
//
//	"AZM1"
//	recipient key id (8 bytes)
//	KEM number (2 bytes)
//	enc length (2 bytes), enc
//	ciphertext
//
// The whole header is the AEAD additional data, and the HPKE info string
// names the recipient's domain, so an envelope can't be moved to another
// domain or have its header changed without failing to open. Only an AEAD is
// used, with no unauthenticated mode to fall back to, which is the first
// lesson of the attacks on gateway encryption in ePrint 2026/1911.
const (
	SealedHeader = "AliasZero-Sealed"
	sealedType   = "application/aliaszero-sealed"
)

var envMagic = []byte("AZM1")

// Errors from Open. ErrOpen covers every way a well formed envelope can fail
// to open, on purpose: the reason is logged on this server and never sent
// back to the sender, so a failed open tells an outsider nothing.
var (
	ErrNotSealed = errors.New("pipe: not a sealed message")
	ErrNoKey     = errors.New("pipe: sealed to a key this server does not hold")
	ErrOpen      = errors.New("pipe: sealed message does not open")
)

func info(rcptDomain string) []byte {
	return []byte("aliaszero sealed mail v1\n" + strings.ToLower(rcptDomain))
}

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

// Inner is an opened message.
type Inner struct {
	From, Rcpt string
	Sent       time.Time
	Raw        []byte
	KeyID      string
	// Seen names this one envelope: the SHA-256 of its header, which holds
	// the HPKE enc value that is new for every seal. A copy of the same
	// envelope has the same Seen.
	Seen  [32]byte
	sig   []byte
	pqsig []byte
}

// Signed reports whether the sender signed the message.
func (in *Inner) Signed() bool { return len(in.sig) > 0 }

// VerifiedBy reports whether the sender's signature checks with k.
func (in *Inner) VerifiedBy(k ed25519.PublicKey) bool {
	return len(in.sig) == ed25519.SignatureSize && len(k) == ed25519.PublicKeySize &&
		ed25519.Verify(k, signedMessage(in.From, in.Rcpt, in.Sent, in.Raw), in.sig)
}

// VerifiedByPQ reports whether the sender's ML-DSA signature (since 2.1.0)
// checks with pk.
func (in *Inner) VerifiedByPQ(pk *mldsa.PublicKey) bool {
	return pqVerify(pk, signedMessage(in.From, in.Rcpt, in.Sent, in.Raw), in.pqsig)
}

// signedMessage is what the sender's Line key signs. It names both ends, so
// a signed message can't be sealed again to someone else and passed off as
// mail to them.
func signedMessage(from, rcpt string, sent time.Time, raw []byte) []byte {
	sum := sha256.Sum256(raw)
	return fmt.Appendf(nil, "aliaszero sealed mail v1\n%s\n%s\n%d\n%s\n",
		strings.ToLower(from), strings.ToLower(rcpt), sent.Unix(), hex.EncodeToString(sum[:]))
}

// Seal makes the sealed message for one recipient. signer is the sending
// AliasZero's Line key, or nil to send unsigned.
func Seal(to *SealPublic, from, rcpt string, raw []byte, signer ed25519.PrivateKey, now time.Time) ([]byte, error) {
	rd := domainOf(rcpt)
	if rd == "" || domainOf(from) == "" {
		return nil, errors.New("pipe: sender and recipient must be addresses")
	}
	kem, err := kemFor(to.KEM)
	if err != nil {
		return nil, err
	}
	if to.pub == nil || kem.ID() != to.KEM {
		return nil, errors.New("pipe: sealing key not parsed")
	}
	sent := now.Truncate(time.Second)
	var pt bytes.Buffer
	fmt.Fprintf(&pt, "from: %s\nrcpt: %s\nsent: %d\n", from, rcpt, sent.Unix())
	if signer != nil {
		msg := signedMessage(from, rcpt, sent, raw)
		pq, err := PQKey(signer)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&pt, "sig: %s\n", base64.StdEncoding.EncodeToString(ed25519.Sign(signer, msg)))
		fmt.Fprintf(&pt, "pqsig: %s\n", base64.StdEncoding.EncodeToString(pqSignHedged(pq, msg)))
	}
	writePad(&pt, pt.Len()+1+len(raw))
	pt.WriteString("\n")
	pt.Write(raw)

	enc, sender, err := hpke.NewSender(to.pub, kdf(), aead(), info(rd))
	if err != nil {
		return nil, err
	}
	var h bytes.Buffer
	h.Write(envMagic)
	h.Write(keyID(to.KEM, to.Raw))
	binary.Write(&h, binary.BigEndian, to.KEM)
	binary.Write(&h, binary.BigEndian, uint16(len(enc)))
	h.Write(enc)
	ct, err := sender.Seal(h.Bytes(), pt.Bytes())
	if err != nil {
		return nil, err
	}
	env := append(h.Bytes(), ct...)
	return outerMessage(headerFrom(raw, from), rcpt, env, now)
}

// maxPad bounds the padding one message gets, so a large message does not
// grow by much more than this. The sizes that say most about a message are
// the small ones, and those are padded in full.
const maxPad = 256 << 10

// maxSealedPlain is the largest padded plaintext whose sealed message,
// base64 in 76 character lines plus its headers, stays under the 25 MiB
// message limit of the SMTP and Line paths.
const maxSealedPlain = (25<<20)/4*3*76/78 - 64<<10

// writePad adds an inner header line "pad: 000..." so the whole plaintext
// is the Padmé length for its size (Nikitin et al., "Reducing Metadata
// Leakage from Encrypted Files and Communication with PURBs", PoPETs 2019).
// HPKE does not hide the length (RFC 9180 section 9.7.6). A reader skips
// header keys it doesn't know, so readers before 2.2.3 open padded mail as
// before. n is the plaintext length without the line.
func writePad(b *bytes.Buffer, n int) {
	const line = len("pad: \n")
	target := padme(n + line)
	if target-n-line > maxPad {
		// Past the cap, round to a whole number of maxPad, so the exact
		// size still doesn't show.
		target = (n + line + maxPad - 1) / maxPad * maxPad
	}
	// Never so much that a mail which fits the 25 MiB limit once sealed
	// (base64 makes it a third larger) no longer does.
	target = max(min(target, maxSealedPlain), n+line)
	extra := target - n - line
	b.WriteString("pad: ")
	b.WriteString(strings.Repeat("0", extra))
	b.WriteString("\n")
}

// padme rounds l up so only about log log l bits of it are left: at most
// 12% larger, and messages of close sizes come out the same size.
func padme(l int) int {
	if l < 2 {
		return l
	}
	e := bits.Len(uint(l)) - 1     // floor(log2 l)
	s := bits.Len(uint(e))         // floor(log2 e) + 1
	mask := (1 << max(e-s, 0)) - 1 // low bits that become zero
	return (l + mask) &^ mask
}

// headerFrom is the bare address in the message's From header, which the
// outer message keeps so the sending domain's DKIM and DMARC still line up.
// The display name stays inside.
func headerFrom(raw []byte, envFrom string) string {
	if m, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
		if a, err := mail.ParseAddress(m.Header.Get("From")); err == nil {
			return a.Address
		}
	}
	return envFrom
}

func outerMessage(from, rcpt string, env []byte, now time.Time) ([]byte, error) {
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", smtpout.QuoteAddress(from))
	fmt.Fprintf(&b, "To: %s\r\n", smtpout.QuoteAddress(rcpt))
	fmt.Fprintf(&b, "Subject: Sealed message\r\n")
	fmt.Fprintf(&b, "Date: %s\r\n", now.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(id), domainOf(from))
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "%s: 1\r\n", SealedHeader)
	fmt.Fprintf(&b, "Content-Type: %s; name=\"sealed.azm\"\r\n", sealedType)
	fmt.Fprintf(&b, "Content-Disposition: attachment; filename=\"sealed.azm\"\r\n")
	fmt.Fprintf(&b, "Content-Transfer-Encoding: base64\r\n\r\n")
	s := base64.StdEncoding.EncodeToString(env)
	for len(s) > 76 {
		b.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	b.WriteString(s + "\r\n")
	return b.Bytes(), nil
}

// IsSealed reports whether a message is a sealed message by its headers.
func IsSealed(raw []byte) bool {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	mt, _, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	return err == nil && mt == sealedType
}

// OuterFrom is the bare From address of a sealed message, for the caller to
// compare with the From inside once it is open.
func OuterFrom(raw []byte) string {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	a, err := mail.ParseAddress(m.Header.Get("From"))
	if err != nil {
		return ""
	}
	return a.Address
}

// Open opens a sealed message delivered to rcpt with whichever of keys it
// was sealed to.
func Open(keys []*SealKey, rcpt string, raw []byte) (*Inner, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, ErrNotSealed
	}
	mt, _, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || mt != sealedType {
		return nil, ErrNotSealed
	}
	if !strings.EqualFold(strings.TrimSpace(m.Header.Get("Content-Transfer-Encoding")), "base64") {
		return nil, ErrNotSealed
	}
	body, err := io.ReadAll(io.LimitReader(m.Body, 64<<20))
	if err != nil {
		return nil, ErrNotSealed
	}
	env, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, string(body)))
	if err != nil {
		return nil, ErrNotSealed
	}
	return openEnvelope(keys, rcpt, env)
}

func openEnvelope(keys []*SealKey, rcpt string, env []byte) (*Inner, error) {
	r := bytes.NewReader(env)
	mg := make([]byte, len(envMagic))
	kid := make([]byte, 8)
	var kem, el uint16
	if _, err := io.ReadFull(r, mg); err != nil || !bytes.Equal(mg, envMagic) {
		return nil, ErrNotSealed
	}
	if _, err := io.ReadFull(r, kid); err != nil {
		return nil, ErrNotSealed
	}
	if binary.Read(r, binary.BigEndian, &kem) != nil || binary.Read(r, binary.BigEndian, &el) != nil {
		return nil, ErrNotSealed
	}
	enc := make([]byte, el)
	if _, err := io.ReadFull(r, enc); err != nil {
		return nil, ErrNotSealed
	}
	hlen := len(env) - r.Len()
	id := hex.EncodeToString(kid)
	var key *SealKey
	for _, k := range keys {
		if k.Public.ID() == id && k.Public.KEM == kem {
			key = k
			break
		}
	}
	if key == nil {
		return nil, fmt.Errorf("%w %s", ErrNoKey, id)
	}
	rc, err := hpke.NewRecipient(enc, key.priv, kdf(), aead(), info(domainOf(rcpt)))
	if err != nil {
		return nil, ErrOpen
	}
	pt, err := rc.Open(env[:hlen], env[hlen:])
	if err != nil {
		return nil, ErrOpen
	}
	in, err := parseInner(pt)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(in.Rcpt, rcpt) {
		return nil, fmt.Errorf("%w: sealed for another recipient", ErrOpen)
	}
	in.KeyID = id
	in.Seen = sha256.Sum256(env[:hlen])
	return in, nil
}

func parseInner(pt []byte) (*Inner, error) {
	br := bufio.NewReader(bytes.NewReader(pt))
	in := &Inner{}
	for {
		ln, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("%w: bad inner header", ErrOpen)
		}
		ln = strings.TrimRight(ln, "\n")
		if ln == "" {
			break
		}
		k, v, ok := strings.Cut(ln, ": ")
		if !ok {
			return nil, fmt.Errorf("%w: bad inner header", ErrOpen)
		}
		switch k {
		case "from":
			in.From = v
		case "rcpt":
			in.Rcpt = v
		case "sent":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%w: bad sent time", ErrOpen)
			}
			in.Sent = time.Unix(n, 0).UTC()
		case "sig":
			s, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, fmt.Errorf("%w: bad signature encoding", ErrOpen)
			}
			in.sig = s
		case "pqsig":
			s, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, fmt.Errorf("%w: bad signature encoding", ErrOpen)
			}
			in.pqsig = s
		}
	}
	if in.From == "" || in.Rcpt == "" || in.Sent.IsZero() {
		return nil, fmt.Errorf("%w: inner header incomplete", ErrOpen)
	}
	rest, _ := io.ReadAll(br)
	in.Raw = rest
	return in, nil
}

// domainOf returns the lower-case domain of an address.
func domainOf(addr string) string {
	addr = strings.Trim(strings.TrimSpace(addr), "<>")
	i := strings.LastIndexByte(addr, '@')
	if i < 0 || i == len(addr)-1 {
		return ""
	}
	return strings.ToLower(addr[i+1:])
}
