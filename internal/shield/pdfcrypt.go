package shield

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strconv"
)

// Many PDFs are encrypted with an empty password: a reader opens them
// without asking, and only printing or copying is switched off. This file
// opens them the same way, by the standard security handler (ISO 32000-2,
// 7.6.4), so their streams are checked like those of any other PDF.

// pdfPad fills a password up to 32 bytes (algorithm 2, step a).
var pdfPad = []byte("\x28\xBF\x4E\x5E\x4E\x75\x8A\x41\x64\x00\x4E\x56\xFF\xFA\x01\x08\x2E\x2E\x00\xB6\xD0\x68\x3E\x80\x2F\x0C\xA9\xFE\x64\x53\x69\x7A")

// How many places in a file are searched for the encryption settings, and how
// long each may be, so a file full of false ones costs no time.
const (
	maxTries = 32
	maxDict  = 64 << 10
)

// pdfKey opens the streams of one encrypted PDF.
type pdfKey struct {
	key    []byte
	aes    bool
	perObj bool // the key changes with the object number, up to AES-128
	none   bool // the streams are not encrypted, only the strings
}

// openPDF finds the key of an encrypted PDF with an empty password, or nil
// when it has another password or a kind of encryption not known here.
func openPDF(b []byte) *pdfKey {
	t := pdfTrailer(b)
	if t == nil {
		return nil
	}
	id, _ := t["ID"].([]any)
	var id0 []byte
	if len(id) > 0 {
		id0, _ = id[0].([]byte)
	}
	switch e := t["Encrypt"].(type) {
	case map[string]any:
		return emptyPassword(e, id0)
	case pdfRef:
		// The object may be there more than once. Only the right one has a
		// password check that comes out.
		heads := objHead.FindAllIndex(b, -1)
		for i, tries := len(heads)-1, 0; i >= 0 && tries < maxTries; i-- {
			if n, ok := objNumber(b[heads[i][0]:heads[i][1]]); !ok || n != int(e) {
				continue
			}
			tries++
			if d := dictAt(b, heads[i][1]); d != nil {
				if k := emptyPassword(d, id0); k != nil {
					return k
				}
			}
		}
	}
	return nil
}

// pdfTrailer is the dictionary with /Encrypt that readers use: the one the
// last startxref leads to, or else the last one in the file.
func pdfTrailer(b []byte) map[string]any {
	locked := func(i int) map[string]any {
		if d := dictAt(b, i); d["Encrypt"] != nil {
			return d
		}
		return nil
	}
	if i := bytes.LastIndex(b, []byte("startxref")); i >= 0 {
		k, s, e := lexPDF(b, i+9)
		if off, err := strconv.Atoi(string(b[s:e])); k == tWord && err == nil && off >= 0 && off < len(b) {
			// Either a cross reference stream, or a table and then the trailer.
			if objHead.Match(b[off:min(len(b), off+64)]) {
				if d := locked(off + bytes.Index(b[off:], []byte("obj")) + 3); d != nil {
					return d
				}
			} else if t := bytes.Index(b[off:], []byte("trailer")); t >= 0 {
				if d := locked(off + t + 7); d != nil {
					return d
				}
			}
		}
	}
	for i, tries := len(b), 0; tries < maxTries; tries++ {
		if i = bytes.LastIndex(b[:i], []byte("trailer")); i < 0 {
			break
		}
		if d := locked(i + 7); d != nil {
			return d
		}
	}
	heads := objHead.FindAllIndex(b, -1)
	for i, tries := len(heads)-1, 0; i >= 0 && tries < maxTries; i, tries = i-1, tries+1 {
		if d := locked(heads[i][1]); d != nil && d["Type"] == "XRef" {
			return d
		}
	}
	return nil
}

// dictAt reads the dictionary that starts at or after i, or nil.
func dictAt(b []byte, i int) map[string]any {
	if i >= len(b) {
		return nil
	}
	v, _ := pdfValue(b[i:min(len(b), i+maxDict)], 0, 0)
	d, _ := v.(map[string]any)
	return d
}

// objNumber reads the first number of "12 0 obj".
func objNumber(h []byte) (int, bool) {
	_, s, e := lexPDF(h, 0)
	n, err := strconv.Atoi(string(h[s:e]))
	return n, err == nil
}

type pdfRef int

// pdfValue reads one value: a name as string, a string as []byte, a number
// as int, a reference as pdfRef, an array as []any, a dictionary as a map.
// Anything else is nil.
func pdfValue(b []byte, i, depth int) (any, int) {
	k, s, e := lexPDF(b, i)
	if depth > 8 {
		return nil, len(b)
	}
	switch k {
	case tName:
		n, _ := name(b, s)
		return n, e
	case tString:
		return pdfString(b[s:e]), e
	case tWord:
		w := string(b[s:e])
		n, err := strconv.Atoi(w)
		if err != nil {
			if w == "true" || w == "false" {
				return w == "true", e
			}
			return nil, e
		}
		if k, s2, e2 := lexPDF(b, e); k == tWord && isInt(string(b[s2:e2])) {
			if k, s3, e3 := lexPDF(b, e2); k == tWord && string(b[s3:e3]) == "R" {
				return pdfRef(n), e3
			}
		}
		return n, e
	case tArrOpen:
		var a []any
		for i = e; len(a) < 4096; {
			if k, _, e = lexPDF(b, i); k == tArrClose || k == tEOF {
				return a, e
			}
			var v any
			v, i = pdfValue(b, i, depth+1)
			a = append(a, v)
		}
		return a, i
	case tDictOpen:
		d := map[string]any{}
		for i = e; len(d) < 4096; {
			k, s, e = lexPDF(b, i)
			if k == tDictClose || k == tEOF {
				return d, e
			}
			if i = e; k != tName {
				continue
			}
			n, _ := name(b, s)
			if k, _, _ := lexPDF(b, i); k == tDictClose || k == tEOF {
				continue
			}
			d[n], i = pdfValue(b, i, depth+1)
		}
		return d, i
	}
	return nil, e
}

// pdfString decodes "(...)" and "<...>".
func pdfString(t []byte) []byte {
	if len(t) < 2 {
		return nil
	}
	in := t[1 : len(t)-1]
	if t[0] == '<' {
		var h []byte
		for _, c := range in {
			if !space(c) {
				h = append(h, c)
			}
		}
		if len(h)%2 == 1 {
			h = append(h, '0')
		}
		o := make([]byte, len(h)/2)
		if _, err := hex.Decode(o, h); err != nil {
			return nil
		}
		return o
	}
	var o []byte
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c == '\r' { // an end of line reads as \n
			if i+1 < len(in) && in[i+1] == '\n' {
				i++
			}
			o = append(o, '\n')
			continue
		}
		if c != '\\' {
			o = append(o, c)
			continue
		}
		if i++; i >= len(in) {
			break
		}
		switch c = in[i]; {
		case c == 'n':
			o = append(o, '\n')
		case c == 'r':
			o = append(o, '\r')
		case c == 't':
			o = append(o, '\t')
		case c == 'b':
			o = append(o, '\b')
		case c == 'f':
			o = append(o, '\f')
		case c == '\r':
			if i+1 < len(in) && in[i+1] == '\n' {
				i++
			}
		case c == '\n':
		case c >= '0' && c <= '7':
			v := 0
			for n := 0; n < 3 && i < len(in) && in[i] >= '0' && in[i] <= '7'; n, i = n+1, i+1 {
				v = v*8 + int(in[i]-'0')
			}
			i--
			o = append(o, byte(v))
		default:
			o = append(o, c)
		}
	}
	return o
}

// emptyPassword works out the key for an empty user or owner password and
// checks it against the file's own password check.
func emptyPassword(d map[string]any, id0 []byte) *pdfKey {
	v, _ := d["V"].(int)
	r, _ := d["R"].(int)
	o, _ := d["O"].([]byte)
	u, _ := d["U"].([]byte)
	p, _ := d["P"].(int)
	if f, _ := d["Filter"].(string); f != "Standard" || r < 2 || r > 6 || len(o) < 32 || len(u) < 32 {
		return nil
	}
	k := &pdfKey{perObj: v < 5}
	if v >= 4 {
		how, _ := d["StmF"].(string)
		cf, _ := d["CF"].(map[string]any)
		f, _ := cf[how].(map[string]any)
		m, _ := f["CFM"].(string)
		switch {
		case how == "" || how == "Identity" || m == "None":
			k.none = true
		case m == "V2":
		case m == "AESV2" || m == "AESV3":
			k.aes = true
		default:
			return nil
		}
	}
	if r >= 5 {
		oe, _ := d["OE"].([]byte)
		ue, _ := d["UE"].([]byte)
		if k.key = key256(r, o, u, oe, ue); k.key == nil {
			return nil
		}
		return k
	}
	meta := true
	if m, ok := d["EncryptMetadata"].(bool); ok {
		meta = m
	}
	bits, _ := d["Length"].(int)
	for _, n := range []int{bits / 8, 16, 5} {
		if n < 5 || n > 16 {
			continue
		}
		if r == 2 {
			n = 5
		}
		for _, pw := range [][]byte{nil, ownerPassword(r, n, o)} {
			if k.key = key128(r, n, pw, o, u, id0, uint32(p), meta); k.key != nil {
				return k
			}
		}
	}
	return nil
}

// key128 is the key up to 128 bits (algorithm 2), checked by algorithm 6.
func key128(r, n int, pw, o, u, id0 []byte, p uint32, meta bool) []byte {
	h := md5.New()
	h.Write(append(bytes.Clone(pw), pdfPad...)[:32])
	h.Write(o[:32])
	_ = binary.Write(h, binary.LittleEndian, p)
	h.Write(id0)
	if r >= 4 && !meta {
		h.Write([]byte{255, 255, 255, 255})
	}
	key := h.Sum(nil)
	if r >= 3 {
		for i := 0; i < 50; i++ {
			s := md5.Sum(key[:n])
			key = s[:]
		}
	}
	key = key[:n]
	if r == 2 {
		if bytes.Equal(rc4With(key, pdfPad), u[:32]) {
			return key
		}
		return nil
	}
	s := md5.Sum(append(bytes.Clone(pdfPad), id0...))
	c := s[:]
	for i := 0; i < 20; i++ {
		c = rc4With(xor(key, byte(i)), c)
	}
	if bytes.Equal(c, u[:16]) {
		return key
	}
	return nil
}

// ownerPassword is the user password that an empty owner password opens
// (algorithm 7).
func ownerPassword(r, n int, o []byte) []byte {
	s := md5.Sum(pdfPad)
	key := s[:]
	if r >= 3 {
		for i := 0; i < 50; i++ {
			s = md5.Sum(key)
			key = s[:]
		}
	}
	key = key[:n]
	c := o[:32]
	if r == 2 {
		return rc4With(key, c)
	}
	for i := 19; i >= 0; i-- {
		c = rc4With(xor(key, byte(i)), c)
	}
	return c
}

// key256 is the 256-bit key (algorithm 2.A).
func key256(r int, o, u, oe, ue []byte) []byte {
	if len(o) < 48 || len(u) < 48 {
		return nil
	}
	try := func(salted, extra, wrapped []byte) []byte {
		if len(wrapped) < 32 || !bytes.Equal(hash256(r, salted[32:40], extra), salted[:32]) {
			return nil
		}
		c, _ := aes.NewCipher(hash256(r, salted[40:48], extra))
		k := make([]byte, 32)
		cipher.NewCBCDecrypter(c, make([]byte, 16)).CryptBlocks(k, wrapped[:32])
		return k
	}
	if k := try(u, nil, ue); k != nil {
		return k
	}
	return try(o, u[:48], oe)
}

// hash256 hashes an empty password (algorithm 2.B, or plain SHA-256 in R5).
func hash256(r int, salt, extra []byte) []byte {
	s := sha256.Sum256(append(bytes.Clone(salt), extra...))
	k := s[:]
	if r == 5 {
		return k
	}
	for i := 0; ; i++ {
		k1 := bytes.Repeat(append(bytes.Clone(k), extra...), 64)
		c, _ := aes.NewCipher(k[:16])
		cipher.NewCBCEncrypter(c, k[16:32]).CryptBlocks(k1, k1)
		switch new(big.Int).Mod(new(big.Int).SetBytes(k1[:16]), big.NewInt(3)).Int64() {
		case 0:
			s := sha256.Sum256(k1)
			k = s[:]
		case 1:
			s := sha512.Sum384(k1)
			k = s[:]
		default:
			s := sha512.Sum512(k1)
			k = s[:]
		}
		if i >= 63 && int(k1[len(k1)-1]) <= i-31 {
			return k[:32]
		}
	}
}

func rc4With(key, in []byte) []byte {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil
	}
	o := make([]byte, len(in))
	c.XORKeyStream(o, in)
	return o
}

func xor(key []byte, v byte) []byte {
	o := bytes.Clone(key)
	for i := range o {
		o[i] ^= v
	}
	return o
}

// object is the key for one object's streams (algorithm 1).
func (k *pdfKey) object(num, gen int) []byte {
	if !k.perObj {
		return k.key
	}
	in := append(bytes.Clone(k.key), byte(num), byte(num>>8), byte(num>>16), byte(gen), byte(gen>>8))
	if k.aes {
		in = append(in, "sAlT"...)
	}
	s := md5.Sum(in)
	return s[:min(len(k.key)+5, 16)]
}

// open decrypts a stream's data. seal encrypts data of the same length again,
// so it fits exactly where the old data was. ok is false when the data can't
// be an encrypted stream.
func (k *pdfKey) open(num, gen int, data []byte) (plain []byte, seal func([]byte) []byte, ok bool) {
	if k.none {
		return bytes.Clone(data), bytes.Clone, true
	}
	key := k.object(num, gen)
	if !k.aes {
		return rc4With(key, data), func(p []byte) []byte { return rc4With(key, p) }, true
	}
	if len(data) < 32 || len(data)%16 != 0 {
		return nil, nil, false
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, false
	}
	all := make([]byte, len(data)-16)
	cipher.NewCBCDecrypter(c, data[:16]).CryptBlocks(all, data[16:])
	pad := int(all[len(all)-1])
	if pad < 1 || pad > 16 {
		pad = 0 // readers are lenient about the padding
	}
	return all[:len(all)-pad], func(p []byte) []byte {
		o := append(bytes.Clone(data[:16]), p...)
		o = append(o, all[len(all)-pad:]...)
		cipher.NewCBCEncrypter(c, o[:16]).CryptBlocks(o[16:], o[16:])
		return o
	}, true
}
