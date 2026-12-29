package relay

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"unicode/utf16"
)

// Text the owner's address can hide in that a simple reader still shows:
// a base64 block pasted into a text part, a PNG's compressed text chunks,
// and a PDF that draws its text with a CID font, whose page holds glyph
// codes that its ToUnicode CMap maps back to characters.

// encodedLeak is errFileNamesOwner for a base64 block in a text part.
type encodedLeak struct{}

func (encodedLeak) Error() string {
	return "the reply has a block of encoded text, such as base64, with your private address in it, remove it and send again"
}

func (encodedLeak) Unwrap() error { return errFileNamesOwner }

// minBase64Run is the shortest base64 run that is decoded: 16 characters
// are 12 bytes, about the shortest address. Shorter runs are mostly words.
const minBase64Run = 16

// maxBase64Starts bounds the lines of one block tried as its first line,
// see base64Leak.
const maxBase64Starts = 4

func base64Char(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// base64Leak reports whether text holds a base64 block that decodes to
// something that shows a private address, read as an attached file is
// (fileNamesOwner): the address itself, or a file such as a PNG or PDF that
// holds it. A block is a run of base64 characters, wrapped over lines as
// RFC 2045 section 6.8 wraps them. A word on its own line just before a
// block would shift the decoding, so the first few lines of a block are
// each tried as its start.
func (s *scrubber) base64Leak(text []byte) bool {
	for i := 0; i < len(text); {
		if !base64Char(text[i]) {
			i++
			continue
		}
		// One block: base64 characters and the line breaks between them.
		var lines [][]byte
		j := i
		for j < len(text) {
			k := j
			for k < len(text) && base64Char(text[k]) {
				k++
			}
			if k > j {
				lines = append(lines, text[j:k])
			}
			n := k
			if n < len(text) && text[n] == '\r' {
				n++
			}
			if n < len(text) && text[n] == '\n' && n+1 < len(text) && base64Char(text[n+1]) && k > j {
				j = n + 1
				continue
			}
			j = k
			break
		}
		for start := 0; start < len(lines) && start < maxBase64Starts; start++ {
			run := bytes.Join(lines[start:], nil)
			if len(run) < minBase64Run {
				break
			}
			if s.base64RunLeaks(run) {
				return true
			}
		}
		i = max(j, i+1)
	}
	return false
}

// base64RunLeaks decodes run, which may hold padding in the middle where
// two blocks were joined, and checks what it holds.
func (s *scrubber) base64RunLeaks(run []byte) bool {
	for _, piece := range bytes.FieldsFunc(run, func(r rune) bool { return r == '=' }) {
		if len(piece) < minBase64Run {
			continue
		}
		if len(piece)%4 == 1 {
			piece = piece[:len(piece)-1] // no whole byte left in it
		}
		dec, err := base64.RawStdEncoding.DecodeString(string(piece))
		if err != nil {
			continue
		}
		if s.fileNamesOwner(dec) || looksText(dec) && s.textHas(dec) {
			return true
		}
	}
	return false
}

// maxPNGChunks bounds the chunks read from one PNG.
const maxPNGChunks = 10000

// pngTexts is the text of a PNG's text chunks (PNG specification, 11.3.4):
// tEXt as it is, and zTXt and iTXt inflated when compressed, keyword and
// translated keyword included.
func (s *scrubber) pngTexts(b []byte, budget *int) [][]byte {
	var out [][]byte
	b = b[8:]
	for n := 0; len(b) >= 12 && n < maxPNGChunks && *budget > 0; n++ {
		size := binary.BigEndian.Uint32(b)
		kind := string(b[4:8])
		if uint64(size) > uint64(len(b)-12) {
			break
		}
		data := b[8 : 8+size]
		b = b[12+size:]
		switch kind {
		case "tEXt":
			out = append(out, data)
		case "zTXt":
			key, rest, ok := bytes.Cut(data, []byte{0})
			out = append(out, key)
			if ok && len(rest) > 0 && rest[0] == 0 {
				out = append(out, s.inflateZ(rest[1:], budget))
			}
		case "iTXt":
			key, rest, ok := bytes.Cut(data, []byte{0})
			out = append(out, key)
			if !ok || len(rest) < 2 {
				continue
			}
			compressed, method := rest[0] == 1, rest[1]
			_, rest, _ = bytes.Cut(rest[2:], []byte{0}) // language tag
			trans, text, _ := bytes.Cut(rest, []byte{0})
			out = append(out, trans)
			if compressed && method == 0 {
				text = s.inflateZ(text, budget)
			}
			out = append(out, text)
		case "IEND":
			return out
		}
	}
	return out
}

func (s *scrubber) inflateZ(z []byte, budget *int) []byte {
	zr, err := zlib.NewReader(bytes.NewReader(z))
	if err != nil {
		return nil
	}
	defer zr.Close()
	return s.readLimited(zr, maxFileEntry, budget)
}

// Bounds for ToUnicode CMaps, so a crafted PDF can't make the relay build
// huge tables.
const (
	maxCMaps       = 32
	maxCMapEntries = 1 << 16
)

// cmap is a ToUnicode CMap (ISO 32000-1, 9.10.3, and Adobe Technical Note
// 5411): character codes, all of one of the widths in widths, mapped to
// UTF-16BE text.
type cmap struct {
	widths []int // byte widths of the codes, longest first
	to     map[string][]byte
}

// parseCMap reads the codespace ranges, bfchar and bfrange sections of a
// CMap. It returns nil when b maps nothing.
func parseCMap(b []byte) *cmap {
	if !bytes.Contains(b, []byte("beginbfchar")) && !bytes.Contains(b, []byte("beginbfrange")) {
		return nil
	}
	m := &cmap{to: map[string][]byte{}}
	seen := map[int]bool{}
	for _, sec := range cmapSections(b, "begincodespacerange", "endcodespacerange") {
		for _, t := range cmapTokens(sec) {
			if w := len(t.hex); !t.list && w > 0 && w <= 4 && !seen[w] {
				seen[w] = true
				m.widths = append(m.widths, w)
			}
		}
	}
	for _, sec := range cmapSections(b, "beginbfchar", "endbfchar") {
		ts := cmapTokens(sec)
		for i := 0; i+1 < len(ts) && len(m.to) < maxCMapEntries; i += 2 {
			if !ts[i].list && !ts[i+1].list {
				m.add(ts[i].hex, ts[i+1].hex)
			}
		}
	}
	for _, sec := range cmapSections(b, "beginbfrange", "endbfrange") {
		ts := cmapTokens(sec)
		for i := 0; i+2 < len(ts) && len(m.to) < maxCMapEntries; i += 3 {
			lo, hi, dst := ts[i], ts[i+1], ts[i+2]
			if lo.list || hi.list || len(lo.hex) != len(hi.hex) || len(lo.hex) == 0 || len(lo.hex) > 4 {
				continue
			}
			a, z := codeValue(lo.hex), codeValue(hi.hex)
			if z < a {
				continue
			}
			// At most maxCMapEntries codes of one range are read, mapped or
			// not, so a range over all of a 4-byte code space costs no more.
			span := int(min(z-a, maxCMapEntries-1))
			for k := 0; k <= span && len(m.to) < maxCMapEntries; k++ {
				code := codeBytes(a+uint32(k), len(lo.hex))
				switch {
				case dst.list && k < len(dst.items):
					m.add(code, dst.items[k])
				case !dst.list && len(dst.hex) > 0:
					// The last byte of the destination counts up.
					d := append([]byte(nil), dst.hex...)
					d[len(d)-1] += byte(k)
					m.add(code, d)
				}
			}
		}
	}
	if len(m.to) == 0 {
		return nil
	}
	if len(m.widths) == 0 {
		for code := range m.to {
			if !seen[len(code)] {
				seen[len(code)] = true
				m.widths = append(m.widths, len(code))
			}
		}
	}
	for i := 1; i < len(m.widths); i++ { // longest first
		for j := i; j > 0 && m.widths[j] > m.widths[j-1]; j-- {
			m.widths[j], m.widths[j-1] = m.widths[j-1], m.widths[j]
		}
	}
	return m
}

func (m *cmap) add(code, dst []byte) {
	if len(code) > 0 && len(code) <= 4 {
		m.to[string(code)] = dst
	}
}

func codeValue(b []byte) uint32 {
	var v uint32
	for _, c := range b {
		v = v<<8 | uint32(c)
	}
	return v
}

func codeBytes(v uint32, n int) []byte {
	out := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		out[i] = byte(v)
		v >>= 8
	}
	return out
}

// decode maps the codes of a shown string to text. A code the CMap doesn't
// map adds nothing.
func (m *cmap) decode(b []byte) []byte {
	var u []uint16
	for i := 0; i < len(b); {
		step := 0
		for _, w := range m.widths {
			if i+w <= len(b) {
				if d, ok := m.to[string(b[i:i+w])]; ok {
					for k := 0; k+1 < len(d); k += 2 {
						u = append(u, uint16(d[k])<<8|uint16(d[k+1]))
					}
					step = w
					break
				}
			}
		}
		if step == 0 {
			step = m.widths[len(m.widths)-1]
		}
		i += step
	}
	return []byte(string(utf16.Decode(u)))
}

// cmapSections are the parts of b between each begin and the end after it.
func cmapSections(b []byte, begin, end string) [][]byte {
	var out [][]byte
	for {
		i := bytes.Index(b, []byte(begin))
		if i < 0 {
			return out
		}
		b = b[i+len(begin):]
		j := bytes.Index(b, []byte(end))
		if j < 0 {
			return append(out, b)
		}
		out = append(out, b[:j])
		b = b[j+len(end):]
	}
}

// cmapToken is a hex string, or an array of them.
type cmapToken struct {
	hex   []byte
	list  bool
	items [][]byte
}

// cmapTokens reads the hex strings and arrays of hex strings in b.
func cmapTokens(b []byte) []cmapToken {
	var out []cmapToken
	var inList *cmapToken
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '<':
			end := bytes.IndexByte(b[i+1:], '>')
			if end < 0 {
				return out
			}
			h, ok := pdfHex(b[i+1 : i+1+end])
			i += end + 1
			if !ok {
				continue
			}
			if inList != nil {
				inList.items = append(inList.items, h)
			} else {
				out = append(out, cmapToken{hex: h})
			}
		case '[':
			inList = &cmapToken{list: true}
		case ']':
			if inList != nil {
				out = append(out, *inList)
				inList = nil
			}
		}
	}
	return out
}

// cidTexts maps the strings each content stream shows through every
// ToUnicode CMap found in the PDF. The relay doesn't track which font a
// string is drawn with, so each CMap is tried on each stream, run together
// as a page prints it and string by string.
func (s *scrubber) cidTexts(maps []*cmap, shown [][][]byte, budget *int) [][]byte {
	var out [][]byte
	for _, m := range maps {
		for _, strs := range shown {
			if *budget <= 0 {
				return out
			}
			var joined, nl []byte
			read := 0
			for _, str := range strs {
				d := m.decode(str)
				read += len(str)
				joined = append(joined, d...)
				nl = append(append(nl, d...), '\n')
			}
			// Charged by the codes read, which bounds the work even when a
			// CMap maps none of them.
			s.spend(budget, read+len(joined))
			out = append(out, joined, nl)
		}
	}
	return out
}

// pdfStringList is each literal and hex string in PDF bytes, decoded
// (ISO 32000-1, 7.3.4), without a text string's byte order mark handling.
func pdfStringList(b []byte) [][]byte {
	var out [][]byte
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '(':
			str, next := pdfLiteral(b, i+1)
			out = append(out, str)
			i = next - 1
		case '<':
			if i+1 < len(b) && b[i+1] == '<' {
				i++
				continue
			}
			end := bytes.IndexByte(b[i+1:], '>')
			if end < 0 {
				return out
			}
			if str, ok := pdfHex(b[i+1 : i+1+end]); ok {
				out = append(out, str)
			}
			i += end + 1
		}
	}
	return out
}
