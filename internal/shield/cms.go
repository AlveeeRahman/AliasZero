package shield

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"io"
	"mime"
	"net/mail"
	"net/textproto"
)

// CMS content types (RFC 5652 sections 4, 5 and 6, RFC 5083 section 1).
var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidEnvelopedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidAuthEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
)

// What a CMS structure is, as far as the shield cares.
const (
	cmsNone      = iota // not CMS: the part is cleaned like any other file
	cmsEncrypted        // EnvelopedData or AuthEnvelopedData: only the owner's key opens it
	cmsSigned           // SignedData with its content inside
)

// maxASN1Depth is how deep the reader follows nested values. Real CMS mail
// needs about ten levels.
const maxASN1Depth = 32

var errASN1 = errors.New("not a CMS structure")

// tlv is one BER value (X.690 section 8.1). content holds what is between
// its header and its end; for an indefinite length that is the values
// before the end-of-contents octets.
type tlv struct {
	class   byte // 0 universal, 2 context-specific
	tag     int
	cons    bool
	content []byte
	full    []byte
}

// readTLV reads the value at the start of b and returns it and what follows.
// CMS is written in BER (RFC 5652 section 1), and S/MIME agents such as
// OpenSSL and NSS write indefinite lengths, so those are read too; every
// length must stay inside b.
func readTLV(b []byte, depth int) (tlv, []byte, error) {
	if depth > maxASN1Depth || len(b) < 2 {
		return tlv{}, nil, errASN1
	}
	t := tlv{class: b[0] >> 6, cons: b[0]&0x20 != 0, tag: int(b[0] & 0x1f)}
	if t.tag == 0x1f {
		return tlv{}, nil, errASN1 // CMS uses no tag numbers this high
	}
	i := 2
	switch l := b[1]; {
	case l < 0x80:
		if int(l) > len(b)-i {
			return tlv{}, nil, errASN1
		}
		t.content, t.full = b[i:i+int(l)], b[:i+int(l)]
		return t, b[i+int(l):], nil
	case l == 0x80:
		if !t.cons {
			return tlv{}, nil, errASN1 // X.690 8.1.3.2: only constructed values
		}
		rest := b[i:]
		for {
			if len(rest) >= 2 && rest[0] == 0 && rest[1] == 0 {
				end := len(b) - len(rest)
				t.content, t.full = b[i:end], b[:end+2]
				return t, rest[2:], nil
			}
			var err error
			if _, rest, err = readTLV(rest, depth+1); err != nil {
				return tlv{}, nil, err
			}
		}
	case l == 0xff:
		return tlv{}, nil, errASN1
	default:
		k := int(l & 0x7f)
		if k > 4 || len(b) < i+k {
			return tlv{}, nil, errASN1
		}
		n := 0
		for _, c := range b[i : i+k] {
			n = n<<8 | int(c)
		}
		i += k
		if n < 0 || n > len(b)-i {
			return tlv{}, nil, errASN1
		}
		t.content, t.full = b[i:i+n], b[:i+n]
		return t, b[i+n:], nil
	}
}

// kids reads every value inside a constructed value, to its very end.
func (t tlv) kids(depth int) ([]tlv, error) {
	if !t.cons {
		return nil, errASN1
	}
	var out []tlv
	for rest := t.content; len(rest) > 0; {
		k, r, err := readTLV(rest, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
		rest = r
		if len(out) > 4096 {
			return nil, errASN1
		}
	}
	return out, nil
}

func (t tlv) is(class byte, tag int, cons bool) bool {
	return t.class == class && t.tag == tag && t.cons == cons
}

func (t tlv) oid() (asn1.ObjectIdentifier, bool) {
	if !t.is(0, asn1.TagOID, false) {
		return nil, false
	}
	var o asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(t.full, &o)
	return o, err == nil && len(rest) == 0
}

// smallInt reads a CMS version number.
func (t tlv) smallInt() (int, bool) {
	if !t.is(0, asn1.TagInteger, false) || len(t.content) != 1 || t.content[0] > 5 {
		return 0, false
	}
	return int(t.content[0]), true
}

// octets is the value of an OCTET STRING, whether written whole or, in BER,
// in pieces (X.690 section 8.7). A context tag stands in for the universal
// one under IMPLICIT tagging. Streaming agents write large content in
// thousands of pieces, so they are read one at a time.
func (t tlv) octets(depth int) ([]byte, bool) {
	if !t.cons {
		return t.content, true
	}
	var out []byte
	for rest := t.content; len(rest) > 0; {
		k, r, err := readTLV(rest, depth+1)
		if err != nil || !k.is(0, asn1.TagOctetString, k.cons) {
			return nil, false
		}
		p, ok := k.octets(depth + 1)
		if !ok {
			return nil, false
		}
		out = append(out, p...)
		rest = r
	}
	return out, true
}

// parseCMS reads b as one CMS ContentInfo (RFC 5652 section 3) and nothing
// after it. For SignedData it also returns the signed content.
func parseCMS(b []byte) (int, []byte) {
	ci, rest, err := readTLV(b, 0)
	if err != nil || len(rest) != 0 || !ci.is(0, asn1.TagSequence, true) {
		return cmsNone, nil
	}
	ks, err := ci.kids(0)
	if err != nil || len(ks) != 2 || !ks[1].is(2, 0, true) {
		return cmsNone, nil
	}
	typ, ok := ks[0].oid()
	if !ok {
		return cmsNone, nil
	}
	inner, err := ks[1].kids(1)
	if err != nil || len(inner) != 1 || !inner[0].is(0, asn1.TagSequence, true) {
		return cmsNone, nil
	}
	fields, err := inner[0].kids(2)
	if err != nil {
		return cmsNone, nil
	}
	switch {
	case typ.Equal(oidEnvelopedData):
		if enveloped(fields, false) {
			return cmsEncrypted, nil
		}
	case typ.Equal(oidAuthEnvelopedData):
		if enveloped(fields, true) {
			return cmsEncrypted, nil
		}
	case typ.Equal(oidSignedData):
		if content, ok := signedData(fields); ok {
			return cmsSigned, content
		}
	}
	return cmsNone, nil
}

// enveloped checks the fields of EnvelopedData (RFC 5652 section 6.1) or,
// with auth, AuthEnvelopedData (RFC 5083 section 2.1):
//
//	version, [0] originatorInfo OPTIONAL, recipientInfos SET,
//	encryptedContentInfo, [1] attributes OPTIONAL,
//	and for AuthEnvelopedData mac OCTET STRING, [2] unauthAttrs OPTIONAL.
func enveloped(f []tlv, auth bool) bool {
	if len(f) < 3 {
		return false
	}
	if _, ok := f[0].smallInt(); !ok {
		return false
	}
	f = f[1:]
	if f[0].is(2, 0, true) {
		f = f[1:]
	}
	if len(f) < 2 || !f[0].is(0, asn1.TagSet, true) {
		return false
	}
	ris, err := f[0].kids(3)
	if err != nil || len(ris) == 0 {
		return false
	}
	for _, ri := range ris {
		// KeyTransRecipientInfo is a SEQUENCE, the other kinds are [1] to [4].
		if !ri.cons || !(ri.class == 0 && ri.tag == asn1.TagSequence || ri.class == 2 && ri.tag >= 1 && ri.tag <= 4) {
			return false
		}
	}
	if !encryptedContent(f[1]) {
		return false
	}
	f = f[2:]
	if len(f) > 0 && f[0].is(2, 1, true) {
		f = f[1:]
	}
	if auth {
		if len(f) == 0 || !f[0].is(0, asn1.TagOctetString, false) || len(f[0].content) == 0 {
			return false
		}
		f = f[1:]
		if len(f) > 0 && f[0].is(2, 2, true) {
			f = f[1:]
		}
	}
	return len(f) == 0
}

// encryptedContent checks EncryptedContentInfo (RFC 5652 section 6.1):
// contentType, contentEncryptionAlgorithm, and the encrypted content, which
// must be there: S/MIME never sends it apart.
func encryptedContent(t tlv) bool {
	if !t.is(0, asn1.TagSequence, true) {
		return false
	}
	f, err := t.kids(3)
	if err != nil || len(f) != 3 {
		return false
	}
	if _, ok := f[0].oid(); !ok || !f[1].is(0, asn1.TagSequence, true) {
		return false
	}
	alg, err := f[1].kids(4)
	if err != nil || len(alg) == 0 {
		return false
	}
	if _, ok := alg[0].oid(); !ok {
		return false
	}
	if f[2].class != 2 || f[2].tag != 0 {
		return false
	}
	data, ok := f[2].octets(4)
	return ok && len(data) > 0
}

// signedData checks the fields of SignedData (RFC 5652 section 5.1) and
// returns its content:
//
//	version, digestAlgorithms SET, encapContentInfo,
//	[0] certificates OPTIONAL, [1] crls OPTIONAL, signerInfos SET.
func signedData(f []tlv) ([]byte, bool) {
	if len(f) < 4 {
		return nil, false
	}
	if _, ok := f[0].smallInt(); !ok || !f[1].is(0, asn1.TagSet, true) || !f[2].is(0, asn1.TagSequence, true) {
		return nil, false
	}
	eci, err := f[2].kids(3)
	if err != nil || len(eci) != 2 || !eci[1].is(2, 0, true) {
		return nil, false // no content: a certificate list, nothing to read
	}
	if _, ok := eci[0].oid(); !ok {
		return nil, false
	}
	ec, err := eci[1].kids(4)
	if err != nil || len(ec) != 1 || ec[0].class != 0 || ec[0].tag != asn1.TagOctetString {
		return nil, false
	}
	content, ok := ec[0].octets(5)
	if !ok || len(content) == 0 {
		return nil, false
	}
	rest := f[3:]
	for _, tag := range []int{0, 1} {
		if len(rest) > 0 && rest[0].is(2, tag, true) {
			rest = rest[1:]
		}
	}
	if len(rest) != 1 || !rest[0].is(0, asn1.TagSet, true) {
		return nil, false
	}
	return content, true
}

// smime cleans an application/pkcs7-mime part (RFC 8551 section 3.2). Only a
// complete CMS structure counts: encrypted data passes as it came, under
// the standard name smime.p7m, so no mail app opens it as a page, a PDF or a
// program. Signed data is cleaned like the mail it holds. Anything else
// returns nil and is cleaned like any other file.
func (c *cleaner) smime(h textproto.MIMEHeader, mt string, body []byte, depth int) (*out, bool, error) {
	der, err := decode(h.Get("Content-Transfer-Encoding"), body)
	if err != nil || len(der) > maxTotal || pdfMark(der) {
		return nil, false, nil
	}
	kind, content := parseCMS(der)
	if kind == cmsNone && cmsWithMore(der) {
		// OpenSSL and some mail apps read the structure and ignore what
		// follows, this reader does not: two readings of one part.
		c.rep.Active++
		c.rep.note(Withheld, or(partName(h, nil), "smime.p7m"), "it is S/MIME with more data after its end, which programs read in different ways")
		return nil, true, nil
	}
	switch kind {
	case cmsEncrypted:
		c.sealed = true // no note: the owner reads it as always
		return p7m(mt, "enveloped-data", der), true, nil
	case cmsSigned:
		if err := c.grow(len(content)); err != nil {
			return nil, false, nil
		}
		ih, ib, ok := entity(content)
		if !ok {
			// An S/MIME reader shows the signed content whatever this
			// reader makes of it, so content it can't read is taken out.
			c.rep.Active++
			c.rep.note(Withheld, or(partName(h, nil), "smime.p7m"), "the signed mail inside it can't be read, so it can't be checked")
			return nil, true, nil
		}
		p, err := c.sealedPart(func() (*out, error) { return c.part(ih, ib, depth+1) })
		if err != nil || p != nil {
			return p, true, err
		}
		c.sealed = true
		return p7m(mt, "signed-data", der), true, nil
	}
	return nil, false, nil
}

// smimeEnding are the names an S/MIME part goes by (RFC 8551 section 3.2.1).
// A mail app opens a part with one of them as S/MIME, whatever its type.
var smimeEnding = map[string]bool{"p7m": true, "p7c": true, "p7z": true}

// cmsWithMore reports b that starts with a whole CMS structure and goes on
// after its end.
func cmsWithMore(b []byte) bool {
	_, rest, err := readTLV(b, 0)
	if err != nil || len(rest) == 0 || len(rest) >= len(b) {
		return false
	}
	kind, _ := parseCMS(b[:len(b)-len(rest)])
	return kind != cmsNone
}

// p7m writes a CMS structure as an S/MIME part of its own.
func p7m(mt, smimeType string, der []byte) *out {
	head := textproto.MIMEHeader{}
	if mt != "application/x-pkcs7-mime" {
		mt = "application/pkcs7-mime"
	}
	head.Set("Content-Type", mime.FormatMediaType(mt, map[string]string{"smime-type": smimeType, "name": "smime.p7m"}))
	head.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "smime.p7m"}))
	head.Set("Content-Transfer-Encoding", "base64")
	return &out{head, encode64(der)}
}

// entity splits a MIME entity, the content of signed data, into its header
// and body.
func entity(b []byte) (textproto.MIMEHeader, []byte, bool) {
	m, err := mail.ReadMessage(bytes.NewReader(b))
	if err != nil {
		return nil, nil, false
	}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		return nil, nil, false
	}
	return textproto.MIMEHeader(m.Header), body, true
}
