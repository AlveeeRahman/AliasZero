package relay

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/url"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/ianaindex"
	"golang.org/x/text/encoding/unicode"
)

// This file reads text in every charset a mail app may label it with, so
// the scrubber matches the owner's address in the characters the customer's
// mail app will show, whatever bytes carry them.

// errUnknownCharset means a charset no decoder here knows.
var errUnknownCharset = errors.New("unknown charset")

// normCharset is a charset label as it is compared: lower case, without
// quotes or surrounding space.
func normCharset(cs string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(cs), `"'`))
}

// plainCharset reports whether text in cs is read byte for byte: no label,
// UTF-8 or US-ASCII. US-ASCII is kept as it is because mail apps often label
// UTF-8 text with it, and an address reads the same in both.
func plainCharset(cs string) bool {
	switch normCharset(cs) {
	case "", "utf-8", "utf8", "us-ascii", "ascii", "us", "ansi_x3.4-1968", "iso646-us", "csascii", "unicode-1-1-utf-8":
		return true
	}
	return false
}

// lookupEncoding finds a decoder for cs in the IANA registry (RFC 2978) and
// then in the WHATWG list mail apps built on browsers use. A charset whose
// text the WHATWG list turns into replacement characters counts as unknown,
// because a mail app may still show it.
func lookupEncoding(cs string) (encoding.Encoding, bool) {
	n := normCharset(cs)
	if n == "" {
		return nil, false
	}
	if e, err := ianaindex.IANA.Encoding(n); err == nil && e != nil {
		return e, true
	}
	if e, err := ianaindex.MIME.Encoding(n); err == nil && e != nil {
		return e, true
	}
	if e, err := htmlindex.Get(n); err == nil && e != nil && e != encoding.Replacement {
		return e, true
	}
	return nil, false
}

// isUTF7 and isUTF32 name the Unicode forms x/text has no index entry for.
func isUTF7(cs string) bool {
	switch normCharset(cs) {
	case "utf-7", "utf7", "unicode-1-1-utf-7", "csunicode11utf7", "x-utf-7":
		return true
	}
	return false
}

func isUTF32(cs string) bool {
	switch normCharset(cs) {
	case "utf-32", "utf32", "utf-32le", "utf-32be", "ucs-4", "iso-10646-ucs-4", "csucs4":
		return true
	}
	return false
}

// decodeCharset reads b in charset cs as UTF-8. It is for matching only, so
// it is lenient: bytes that are not valid in cs read as U+FFFD.
func decodeCharset(cs string, b []byte) ([]byte, error) {
	text, _, ok := toUTF8(cs, b)
	if !ok {
		return nil, errUnknownCharset
	}
	return text, nil
}

// wordDecoder decodes RFC 2047 encoded words in any charset decodeCharset
// knows. An encoded word in a charset nobody knows is read as Latin-1, which
// keeps every ASCII byte as it is, so an address in it can still be found.
var wordDecoder = &mime.WordDecoder{CharsetReader: func(cs string, r io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return nil, err
	}
	if text, err := decodeCharset(cs, b); err == nil {
		return bytes.NewReader(text), nil
	}
	var out []byte
	for _, c := range b {
		out = utf8.AppendRune(out, rune(c))
	}
	return bytes.NewReader(out), nil
}}

// utf32Codec reads and writes UTF-32 (Unicode chapter 3.10). A byte order
// mark decides the byte order and is written back. Without one, UTF-32 is
// big-endian unless the label says le.
func utf32Codec(cs string, b []byte) ([]byte, func([]byte) []byte, bool) {
	if len(b)%4 != 0 {
		return nil, nil, false
	}
	big := !strings.HasSuffix(normCharset(cs), "le")
	bom := false
	switch {
	case len(b) >= 4 && b[0] == 0xFF && b[1] == 0xFE && b[2] == 0 && b[3] == 0:
		big, bom, b = false, true, b[4:]
	case len(b) >= 4 && b[0] == 0 && b[1] == 0 && b[2] == 0xFE && b[3] == 0xFF:
		big, bom, b = true, true, b[4:]
	}
	var out []byte
	for i := 0; i+4 <= len(b); i += 4 {
		var u uint32
		if big {
			u = uint32(b[i])<<24 | uint32(b[i+1])<<16 | uint32(b[i+2])<<8 | uint32(b[i+3])
		} else {
			u = uint32(b[i+3])<<24 | uint32(b[i+2])<<16 | uint32(b[i+1])<<8 | uint32(b[i])
		}
		r := rune(u)
		if u > utf8.MaxRune || !utf8.ValidRune(r) {
			r = utf8.RuneError
		}
		out = utf8.AppendRune(out, r)
	}
	return out, func(t []byte) []byte {
		var o []byte
		put := func(u uint32) {
			if big {
				o = append(o, byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
			} else {
				o = append(o, byte(u), byte(u>>8), byte(u>>16), byte(u>>24))
			}
		}
		if bom {
			put(0xFEFF)
		}
		for _, r := range string(t) {
			put(uint32(r))
		}
		return o
	}, true
}

// utf7Direct are the characters RFC 2152 lets UTF-7 write as themselves
// (Set D, Set O and the spaces), except "+", which starts a shifted run.
func utf7Direct(r rune) bool {
	switch {
	case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		return true
	case r == ' ', r == '\t', r == '\r', r == '\n':
		return true
	}
	return strings.ContainsRune(`'(),-./:?!"#$%&*;<=>@[]^_`+"`"+`{|}`, r)
}

const utf7Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

var utf7Enc = base64.NewEncoding(utf7Alphabet).WithPadding(base64.NoPadding)

// utf7Decode reads UTF-7 (RFC 2152). ok is false for bytes UTF-7 can't
// carry, a shifted run that is not whole UTF-16, or bits left over that
// are not zero.
func utf7Decode(b []byte) ([]byte, bool) {
	var out []byte
	for i := 0; i < len(b); {
		c := b[i]
		if c >= 0x80 {
			return nil, false
		}
		if c != '+' {
			out = append(out, c)
			i++
			continue
		}
		i++
		if i < len(b) && b[i] == '-' {
			out = append(out, '+')
			i++
			continue
		}
		j := i
		for j < len(b) && strings.IndexByte(utf7Alphabet, b[j]) >= 0 {
			j++
		}
		run := b[i:j]
		var bits, n uint32
		var units []uint16
		for _, ch := range run {
			bits = bits<<6 | uint32(strings.IndexByte(utf7Alphabet, ch))
			n += 6
			if n >= 16 {
				n -= 16
				units = append(units, uint16(bits>>n))
				bits &= 1<<n - 1
			}
		}
		if n >= 6 || bits != 0 {
			return nil, false
		}
		for _, r := range utf16.Decode(units) {
			out = utf8.AppendRune(out, r)
		}
		i = j
		if i < len(b) && b[i] == '-' {
			i++
		}
	}
	return out, true
}

// utf7Encode writes UTF-8 text as UTF-7 (RFC 2152). Every shifted run ends
// in "-", so the next character can never be read as part of it.
func utf7Encode(t []byte) []byte {
	var out, run []byte
	flush := func() {
		if len(run) == 0 {
			return
		}
		out = append(out, '+')
		out = append(out, utf7Enc.EncodeToString(run)...)
		out = append(out, '-')
		run = run[:0]
	}
	for _, r := range string(t) {
		switch {
		case r == '+':
			flush()
			out = append(out, '+', '-')
		case utf7Direct(r):
			flush()
			out = append(out, byte(r))
		default:
			for _, u := range utf16.Encode([]rune{r}) {
				run = append(run, byte(u>>8), byte(u))
			}
		}
	}
	flush()
	return out
}

// xtextCodec reads and writes text in a charset x/text knows. Characters the
// charset can't write, such as a support name in another script, are written
// as the charset's own replacement.
func xtextCodec(e encoding.Encoding, b []byte) ([]byte, func([]byte) []byte, bool) {
	text, err := e.NewDecoder().Bytes(b)
	if err != nil {
		return nil, nil, false
	}
	return text, func(t []byte) []byte {
		out, err := encoding.ReplaceUnsupported(e.NewEncoder()).Bytes(t)
		if err != nil {
			return []byte(strings.ToValidUTF8(string(t), "?"))
		}
		return out
	}, true
}

// otherCharset is toUTF8 for the charsets it does not handle itself.
func otherCharset(cs string, b []byte) ([]byte, func([]byte) []byte, bool) {
	switch {
	case plainCharset(cs):
		return b, func(t []byte) []byte { return t }, true
	case isUTF7(cs):
		text, ok := utf7Decode(b)
		return text, utf7Encode, ok
	case isUTF32(cs):
		return utf32Codec(cs, b)
	}
	e, ok := lookupEncoding(cs)
	if !ok {
		return nil, nil, false
	}
	if e == unicode.UTF8 {
		return b, func(t []byte) []byte { return t }, true
	}
	return xtextCodec(e, b)
}

// ext2231 rewrites the RFC 2231 extended parameters of a Content-Type or
// Content-Disposition value (name*=charset'lang'%XX, and name*0*=, name*1*=
// continuations) as one UTF-8 parameter each. Go's mime package reads only
// us-ascii and utf-8 there and drops any other charset, so a file name in
// windows-1252 would be skipped by the scrubber but shown by the customer's
// mail app. A charset nobody knows is read as Latin-1, for the same reason
// as in wordDecoder. Values without such parameters come back as they are.
func ext2231(v string) string {
	if !strings.Contains(v, "*") {
		return v
	}
	parts := splitParams(v)
	if len(parts) < 2 {
		return v
	}
	type piece struct {
		n     int
		ext   bool
		value string
	}
	byKey := map[string][]piece{}
	var order []string
	var keep []string
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(p, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if !ok || !strings.Contains(k, "*") {
			keep = append(keep, p)
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		base, rest, _ := strings.Cut(k, "*")
		pc := piece{ext: strings.HasSuffix(k, "*"), value: val}
		if num := strings.TrimSuffix(rest, "*"); num != "" {
			if _, err := fmt.Sscanf(num, "%d", &pc.n); err != nil || pc.n < 0 || pc.n > 999 {
				keep = append(keep, p)
				continue
			}
		}
		if _, seen := byKey[base]; !seen {
			order = append(order, base)
		}
		byKey[base] = append(byKey[base], pc)
	}
	if len(order) == 0 {
		return v
	}
	out := []string{strings.TrimSpace(parts[0])}
	for _, p := range keep {
		out = append(out, strings.TrimSpace(p))
	}
	for _, base := range order {
		pcs := byKey[base]
		var raw []byte
		cs := ""
		for n := 0; n <= 999; n++ {
			found := false
			for _, pc := range pcs {
				if pc.n != n {
					continue
				}
				found = true
				val := pc.value
				if pc.ext {
					if n == 0 {
						c, rest, ok := strings.Cut(val, "'")
						_, rest2, ok2 := strings.Cut(rest, "'")
						if ok && ok2 {
							cs, val = c, rest2
						}
					}
					if dec, err := url.PathUnescape(val); err == nil {
						val = dec
					}
				}
				raw = append(raw, val...)
				break
			}
			if !found {
				break
			}
		}
		var text []byte
		if dec, err := decodeCharset(cs, raw); err == nil {
			text = dec
		} else {
			for _, c := range raw {
				text = utf8.AppendRune(text, rune(c))
			}
		}
		out = append(out, base+"*=utf-8''"+attrEscape(text))
	}
	return strings.Join(out, "; ")
}

// splitParams splits a header value at the semicolons outside quoted
// strings.
func splitParams(v string) []string {
	var out []string
	start, quoted, esc := 0, false, false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case esc:
			esc = false
		case c == '\\' && quoted:
			esc = true
		case c == '"':
			quoted = !quoted
		case c == ';' && !quoted:
			out = append(out, v[start:i])
			start = i + 1
		}
	}
	return append(out, v[start:])
}

// attrEscape percent-encodes everything but the attribute-char set of
// RFC 2231 section 7, so the value can't end the parameter early.
func attrEscape(b []byte) string {
	var o strings.Builder
	for _, c := range b {
		if c < 0x80 && (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("!#$&+-.^_`|~", c) >= 0) {
			o.WriteByte(c)
			continue
		}
		fmt.Fprintf(&o, "%%%02X", c)
	}
	return o.String()
}
