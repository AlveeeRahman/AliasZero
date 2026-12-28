package relay

import (
	"bytes"
	"html"
	"math"
	"mime"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// This file holds the encodings a reply can hide an address or a name in,
// for the scrubber to read them: RFC 2047 encoded words, Latin-1 and UTF-16
// text, format=flowed lines, uuencode and internationalized domain names.

// decodeWords decodes RFC 2047 encoded words in a header value. A value that
// can't be decoded comes back as it was.
func decodeWords(v string) string {
	if !strings.Contains(v, "=?") {
		return v
	}
	if dec, err := wordDecoder.DecodeHeader(v); err == nil {
		return dec
	}
	return v
}

// encodeWords writes a header value back for a header: every run of words
// with a character beyond ASCII becomes one encoded word. A run is encoded
// together, its spaces inside, because RFC 2047 section 6.2 drops the space
// between two encoded words: encoded one by one, "Jöran Ünal" would read
// "JöranÜnal".
func encodeWords(v string) string {
	needs := func(w string) bool {
		return strings.ContainsFunc(w, func(r rune) bool { return r >= utf8.RuneSelf || (r < ' ' && r != '\t') })
	}
	words := strings.Split(v, " ")
	out := make([]string, 0, len(words))
	for i := 0; i < len(words); i++ {
		if !needs(words[i]) {
			out = append(out, words[i])
			continue
		}
		// The run goes on over empty words (two spaces in a row) when an
		// encoded word follows them, since that whitespace is dropped too.
		j := i + 1
		for j < len(words) {
			k := j
			for k < len(words) && words[k] == "" {
				k++
			}
			if k == len(words) || !needs(words[k]) {
				break
			}
			j = k + 1
		}
		out = append(out, mime.QEncoding.Encode("utf-8", strings.Join(words[i:j], " ")))
		i = j - 1
	}
	return strings.Join(out, " ")
}

// entityNames are the HTML entity names of the letters a name can hold, such
// as "eacute" for é, found by asking the HTML decoder about each candidate.
var entityNames = func() map[rune][]string {
	m := map[rune][]string{}
	var cands []string
	for c := 'A'; c <= 'z'; c++ {
		if unicode.IsLetter(c) {
			for _, s := range []string{"acute", "grave", "circ", "tilde", "uml", "ring", "cedil", "slash", "caron"} {
				cands = append(cands, string(c)+s)
			}
		}
	}
	cands = append(cands, "AElig", "aelig", "ETH", "eth", "THORN", "thorn", "szlig", "OElig", "oelig")
	for _, n := range cands {
		ent := "&" + n + ";"
		dec := html.UnescapeString(ent)
		if r, size := utf8.DecodeRuneInString(dec); dec != ent && size == len(dec) {
			m[r] = append(m[r], n)
		}
	}
	return m
}()

// cp1252 maps the bytes 0x80 to 0x9F of Windows-1252 that differ from
// Latin-1. Bytes it leaves out map as in Latin-1.
var cp1252 = map[byte]rune{
	0x80: '€', 0x82: '‚', 0x83: 'ƒ', 0x84: '„', 0x85: '…', 0x86: '†', 0x87: '‡', 0x88: 'ˆ', 0x89: '‰',
	0x8A: 'Š', 0x8B: '‹', 0x8C: 'Œ', 0x8E: 'Ž', 0x91: '‘', 0x92: '’', 0x93: '“', 0x94: '”', 0x95: '•',
	0x96: '–', 0x97: '—', 0x98: '˜', 0x99: '™', 0x9A: 'š', 0x9B: '›', 0x9C: 'œ', 0x9E: 'ž', 0x9F: 'Ÿ',
}

// toUTF8 converts text in charset to UTF-8 for matching, and returns back,
// which converts it to charset again. Every charset x/text knows is read,
// and UTF-7 and UTF-32 too, because an address only reads as ASCII bytes in
// some of them. ok is false for a charset no decoder here knows, and for
// UTF-7, UTF-16 or UTF-32 that isn't whole: such text can't be checked.
func toUTF8(charset string, b []byte) (text []byte, back func([]byte) []byte, ok bool) {
	switch strings.ToLower(strings.Trim(strings.TrimSpace(charset), `"`)) {
	case "iso-8859-1", "iso8859-1", "iso_8859-1", "latin1", "latin-1", "l1", "windows-1252", "cp1252", "x-cp1252":
		rev := map[rune]byte{}
		for k, v := range cp1252 {
			rev[v] = k
		}
		win := strings.Contains(strings.ToLower(charset), "1252")
		var out []byte
		for _, c := range b {
			r := rune(c)
			if w, found := cp1252[c]; win && found {
				r = w
			}
			out = utf8.AppendRune(out, r)
		}
		return out, func(t []byte) []byte {
			var o []byte
			for _, r := range string(t) {
				switch c, found := rev[r]; {
				case win && found:
					o = append(o, c)
				case r <= 0xFF:
					o = append(o, byte(r))
				default:
					o = append(o, '?')
				}
			}
			return o
		}, true
	case "utf-16", "utf16", "utf-16le", "utf-16be", "ucs-2":
		if len(b)%2 != 0 {
			return nil, nil, false
		}
		cs := strings.ToLower(charset)
		big := !strings.Contains(cs, "le")
		bom := false
		if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
			big, bom, b = false, true, b[2:]
		} else if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
			big, bom, b = true, true, b[2:]
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			if big {
				u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
			} else {
				u[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
			}
		}
		return []byte(string(utf16.Decode(u))), func(t []byte) []byte {
			var o []byte
			if bom {
				if big {
					o = append(o, 0xFE, 0xFF)
				} else {
					o = append(o, 0xFF, 0xFE)
				}
			}
			for _, c := range utf16.Encode([]rune(string(t))) {
				if big {
					o = append(o, byte(c>>8), byte(c))
				} else {
					o = append(o, byte(c), byte(c>>8))
				}
			}
			return o
		}, true
	}
	return otherCharset(charset, b)
}

// flowedLine is one line of format=flowed text (RFC 3676): its quote depth
// and its text without the quote marks and the space stuffing.
func flowedLine(l string) (int, string) {
	d := 0
	for d < len(l) && l[d] == '>' {
		d++
	}
	return d, strings.TrimPrefix(l[d:], " ")
}

// writeFlowed writes one line of text at quote depth d, with the space
// stuffing RFC 3676 asks for.
func writeFlowed(b *strings.Builder, d int, text string) {
	if d > 0 {
		b.WriteString(strings.Repeat(">", d) + " ")
	} else if strings.HasPrefix(text, " ") || strings.HasPrefix(text, ">") || strings.HasPrefix(text, "From ") {
		b.WriteString(" ")
	}
	b.WriteString(text)
}

// unflow joins the soft line breaks of format=flowed text, so every
// paragraph reads as one line.
func unflow(b []byte, delsp bool) []byte {
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	final := strings.HasSuffix(s, "\n")
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	var out, cur strings.Builder
	depth, open := 0, false
	flush := func(last bool) {
		writeFlowed(&out, depth, cur.String())
		if !last || final {
			out.WriteString("\r\n")
		}
		cur.Reset()
		open = false
	}
	for i, l := range lines {
		d, text := flowedLine(l)
		if open && d != depth {
			flush(false)
		}
		depth = d
		soft := strings.HasSuffix(text, " ") && text != "-- "
		if soft && delsp {
			text = text[:len(text)-1]
		}
		cur.WriteString(text)
		open = soft
		if !soft || i == len(lines)-1 {
			flush(i == len(lines)-1)
		}
	}
	return []byte(out.String())
}

// reflow breaks the long lines of unflowed text again with soft line
// breaks, so no line grows past what mail allows.
func reflow(b []byte, delsp bool) []byte {
	const limit = 76
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	final := strings.HasSuffix(s, "\n")
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	var out strings.Builder
	for i, l := range lines {
		d, text := flowedLine(l)
		for len(text) > limit {
			cut := -1
			if !delsp {
				// Break after a space: it stays and marks the break.
				cut = strings.LastIndexByte(text[:limit], ' ') + 1
				if cut <= 0 {
					if j := strings.IndexByte(text[limit:], ' '); j >= 0 {
						cut = limit + j + 1
					} else {
						break
					}
				}
				if cut >= len(text) {
					break
				}
				writeFlowed(&out, d, text[:cut])
			} else {
				// With delsp=yes the space that marks the break is dropped
				// again, so it can be added anywhere.
				cut = limit
				for cut > 1 && !utf8.RuneStart(text[cut]) {
					cut--
				}
				writeFlowed(&out, d, text[:cut]+" ")
			}
			out.WriteString("\r\n")
			text = text[cut:]
		}
		writeFlowed(&out, d, text)
		if i < len(lines)-1 || final {
			out.WriteString("\r\n")
		}
	}
	return []byte(out.String())
}

// uuHead is the "begin" line of a uuencoded body.
func uuHead(body []byte) string {
	for _, l := range strings.Split(string(body), "\n") {
		if l = strings.TrimRight(l, "\r"); strings.HasPrefix(l, "begin ") {
			return l
		}
	}
	return "begin 644 file"
}

// uudecode decodes a uuencoded body. ok is false when it is not one.
func uudecode(body []byte) ([]byte, bool) {
	var out []byte
	started := false
	for _, l := range strings.Split(string(body), "\n") {
		l = strings.TrimRight(l, "\r ")
		if !started {
			started = strings.HasPrefix(l, "begin ")
			continue
		}
		if l == "end" {
			return out, true
		}
		if l == "" || l == "`" {
			continue
		}
		n := int((l[0] - ' ') & 63)
		data := l[1:]
		if len(data) < (n+2)/3*4 {
			return nil, false
		}
		var line []byte
		for i := 0; i+4 <= len(data) && len(line) < n; i += 4 {
			c := [4]byte{}
			for j := range c {
				c[j] = (data[i+j] - ' ') & 63
			}
			line = append(line, c[0]<<2|c[1]>>4, c[1]<<4|c[2]>>2, c[2]<<6|c[3])
		}
		out = append(out, line[:n]...)
	}
	return nil, false
}

// uuencode encodes data under the begin line head.
func uuencode(head string, data []byte) []byte {
	enc := func(c byte) byte {
		if c == 0 {
			return '`'
		}
		return c + ' '
	}
	var b bytes.Buffer
	b.WriteString(head + "\r\n")
	for len(data) > 0 {
		n := min(len(data), 45)
		chunk := append(append([]byte{}, data[:n]...), 0, 0)
		b.WriteByte(enc(byte(n)))
		for i := 0; i < n; i += 3 {
			b.WriteByte(enc(chunk[i] >> 2))
			b.WriteByte(enc((chunk[i]<<4 | chunk[i+1]>>4) & 63))
			b.WriteByte(enc((chunk[i+1]<<2 | chunk[i+2]>>6) & 63))
			b.WriteByte(enc(chunk[i+2] & 63))
		}
		b.WriteString("\r\n")
		data = data[n:]
	}
	b.WriteString("`\r\nend\r\n")
	return b.Bytes()
}

// domainForms is a domain as written, in punycode and in Unicode, so an
// address matches in either spelling.
func domainForms(domain string) []string {
	labels := strings.Split(domain, ".")
	ascii := make([]string, len(labels))
	uni := make([]string, len(labels))
	for i, l := range labels {
		ascii[i], uni[i] = l, l
		if strings.HasPrefix(l, "xn--") {
			if u, ok := punyDecode(l[4:]); ok {
				uni[i] = strings.ToLower(u)
			}
		} else if strings.ContainsFunc(l, func(r rune) bool { return r >= utf8.RuneSelf }) {
			if a, ok := punyEncode(strings.ToLower(l)); ok {
				ascii[i] = "xn--" + a
			}
		}
	}
	forms := []string{domain}
	for _, f := range []string{strings.Join(ascii, "."), strings.Join(uni, ".")} {
		if f != domain && (len(forms) < 2 || forms[1] != f) {
			forms = append(forms, f)
		}
	}
	return forms
}

// Punycode, RFC 3492.
const (
	pcBase, pcTmin, pcTmax, pcSkew, pcDamp = 36, 1, 26, 38, 700
	pcInitialBias, pcInitialN              = 72, 128
)

func pcAdapt(delta, points int, first bool) int {
	if first {
		delta /= pcDamp
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > ((pcBase-pcTmin)*pcTmax)/2 {
		delta /= pcBase - pcTmin
		k += pcBase
	}
	return k + (pcBase-pcTmin+1)*delta/(delta+pcSkew)
}

func pcThreshold(k, bias int) int {
	return max(pcTmin, min(pcTmax, k-bias))
}

func punyEncode(s string) (string, bool) {
	runes := []rune(s)
	var out []byte
	for _, r := range runes {
		if r < 0x80 {
			out = append(out, byte(r))
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	n, delta, bias := pcInitialN, 0, pcInitialBias
	for h < len(runes) {
		m := math.MaxInt32
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		if (m - n) > (math.MaxInt32-delta)/(h+1) {
			return "", false
		}
		delta += (m - n) * (h + 1)
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) == n {
				q := delta
				for k := pcBase; ; k += pcBase {
					t := pcThreshold(k, bias)
					if q < t {
						break
					}
					out = append(out, digit(t+(q-t)%(pcBase-t)))
					q = (q - t) / (pcBase - t)
				}
				out = append(out, digit(q))
				bias = pcAdapt(delta, h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return string(out), true
}

func punyDecode(s string) (string, bool) {
	var out []rune
	if b := strings.LastIndexByte(s, '-'); b >= 0 {
		for _, c := range s[:b] {
			if c >= 0x80 {
				return "", false
			}
			out = append(out, c)
		}
		s = s[b+1:]
	}
	n, i, bias := pcInitialN, 0, pcInitialBias
	for pos := 0; pos < len(s); {
		oldi, w := i, 1
		for k := pcBase; ; k += pcBase {
			if pos >= len(s) {
				return "", false
			}
			c := s[pos]
			pos++
			var d int
			switch {
			case 'a' <= c && c <= 'z':
				d = int(c - 'a')
			case 'A' <= c && c <= 'Z':
				d = int(c - 'A')
			case '0' <= c && c <= '9':
				d = int(c-'0') + 26
			default:
				return "", false
			}
			if d > (math.MaxInt32-i)/w {
				return "", false
			}
			i += d * w
			t := pcThreshold(k, bias)
			if d < t {
				break
			}
			if w > math.MaxInt32/(pcBase-t) {
				return "", false
			}
			w *= pcBase - t
		}
		bias = pcAdapt(i-oldi, len(out)+1, oldi == 0)
		n += i / (len(out) + 1)
		i %= len(out) + 1
		if n > utf8.MaxRune {
			return "", false
		}
		out = append(out[:i], append([]rune{rune(n)}, out[i:]...)...)
		i++
	}
	return string(out), true
}
