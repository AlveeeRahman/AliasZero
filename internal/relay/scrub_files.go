package relay

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The relay can't rewrite a file the owner attaches without breaking it, so
// a file that shows the owner's address is refused and the owner is told
// which one. A file is read as far as a simple reader can show its text: the
// bytes as they are (PDF Info and XMP, older Office files, also as UTF-16),
// every file inside a zip archive (Office, OpenDocument, a zipped log), a
// gzip file, a PNG's text chunks, and the text a PDF's pages print, also
// from compressed (FlateDecode) content streams and through a CID font's
// ToUnicode CMap (scrub_encoded.go).

// fileLeak is errFileNamesOwner with the name of the file.
type fileLeak struct{ name string }

func (e fileLeak) Error() string {
	n := shownFileName(e.name)
	if n == "" {
		return errFileNamesOwner.Error()
	}
	return fmt.Sprintf("the attached file %s has your private address in it, in its text or its properties, remove it from the file or send the file another way", n)
}

func (e fileLeak) Unwrap() error { return errFileNamesOwner }

// shownFileName quotes a file name for the refusal, which ends up in an SMTP
// reply: printable ASCII only, other characters escaped, and cut short.
func shownFileName(name string) string {
	if name == "" {
		return ""
	}
	if r := []rune(name); len(r) > 80 {
		name = string(r[:80]) + "..."
	}
	return fmt.Sprintf("%+q", name)
}

const (
	// maxFileText bounds the bytes unpacked from one attachment, at every
	// depth together, so a small archive can't make the relay inflate
	// gigabytes.
	maxFileText = 16 << 20
	// maxReplyFileText bounds it for all the attachments of one reply.
	maxReplyFileText = 64 << 20
	// maxFileEntry bounds one file inside an archive.
	maxFileEntry = 8 << 20
	// maxFileEntries bounds the files read from one archive.
	maxFileEntries = 4096
	// maxFileDepth bounds archives inside archives.
	maxFileDepth = 4
	// maxPDFStreams bounds the streams read from one PDF.
	maxPDFStreams = 10000
)

// fileNamesOwner reports whether an attached file shows a private address,
// or the owner's name where it labels an address in its text (such as a
// "From: Name" line of a printed earlier mail). The owner's name alone is no
// reason, a document can mention it for good reason.
func (s *scrubber) fileNamesOwner(b []byte) bool {
	// One attachment unpacks at most maxFileText, and all the attachments
	// of one reply together at most maxReplyFileText.
	if !s.fileBudgetSet {
		s.fileBudget, s.fileBudgetSet = maxReplyFileText, true
	}
	budget := min(maxFileText, s.fileBudget)
	before := budget
	leak := s.fileLeaks(b, "", 0, &budget)
	s.fileBudget -= before - budget
	return leak
}

// textHas reports whether text extracted from a file names the owner: an
// address, also as a reader shows it, or the name where it labels one.
func (s *scrubber) textHas(t []byte) bool {
	return s.plainHas(t) || s.foldHas(t)
}

func (s *scrubber) spend(budget *int, n int) {
	*budget -= n
	if s.readHook != nil {
		s.readHook(n)
	}
}

// readLimited reads r up to limit bytes and the budget, and charges what it
// read. A read error keeps what was read before it.
func (s *scrubber) readLimited(r io.Reader, limit int, budget *int) []byte {
	limit = min(limit, *budget)
	if limit <= 0 {
		return nil
	}
	data, _ := io.ReadAll(io.LimitReader(r, int64(limit)))
	s.spend(budget, len(data))
	return data
}

func (s *scrubber) fileLeaks(b []byte, name string, depth int, budget *int) bool {
	if s.re.Match(b) || s.re.Match(utf16Text(b)) {
		return true
	}
	if depth > 0 && looksText(b) && s.textHas(b) {
		return true
	}
	if depth > 0 && xmlName(name) && s.textHas(newHTMLView(b, true, false).text) {
		return true
	}
	if depth >= maxFileDepth || *budget <= 0 {
		return false
	}
	switch {
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return false
		}
		for i, f := range z.File {
			if i >= maxFileEntries || *budget <= 0 {
				break
			}
			if f.FileInfo().IsDir() {
				continue
			}
			if s.re.MatchString(f.Name) || s.foldHas([]byte(f.Name)) {
				return true
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			data := s.readLimited(rc, maxFileEntry, budget)
			rc.Close()
			if s.fileLeaks(data, f.Name, depth+1, budget) {
				return true
			}
		}
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return false
		}
		data := s.readLimited(zr, maxFileEntry, budget)
		return s.fileLeaks(data, strings.TrimSuffix(name, ".gz"), depth+1, budget)
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		for _, t := range s.pngTexts(b, budget) {
			if s.fileLeaks(t, "", depth+1, budget) {
				return true
			}
		}
	case bytes.Contains(b[:min(len(b), 1024)], []byte("%PDF-")):
		for _, t := range s.pdfTexts(b, budget) {
			if s.textHas(t) || s.re.Match(utf16Text(t)) {
				return true
			}
		}
	}
	return false
}

// looksText reports whether b is UTF-8 text a simple reader shows as is.
func looksText(b []byte) bool {
	return len(b) > 0 && utf8.Valid(b) && bytes.IndexByte(b, 0) < 0
}

// xmlName reports whether a file in an archive is XML or HTML, whose text
// runs may split an address (a Word document splits text into runs).
func xmlName(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".xml", ".rels", ".html", ".htm", ".xhtml", ".svg", ".opf", ".ncx":
		return true
	}
	return false
}

// pdfTexts is the text a PDF shows, as far as a simple reader can tell
// without its fonts: every string in the file and in its content streams,
// one per line and also run together (a page can print an address in
// pieces), and the inflated streams as they are.
func (s *scrubber) pdfTexts(b []byte, budget *int) [][]byte {
	var out [][]byte
	nl, joined := pdfStrings(b)
	out = append(out, nl, joined)
	var maps []*cmap
	var shown [][][]byte // the strings of each stream, for the CMaps
	n := 0
	for i := 0; i < len(b) && n < maxPDFStreams && *budget > 0; {
		j := bytes.Index(b[i:], []byte("stream"))
		if j < 0 {
			break
		}
		k := i + j
		i = k + len("stream")
		if k > 0 && (b[k-1] >= 'a' && b[k-1] <= 'z' || b[k-1] >= 'A' && b[k-1] <= 'Z') {
			continue // "endstream"
		}
		start := i
		switch {
		case bytes.HasPrefix(b[start:], []byte("\r\n")):
			start += 2
		case bytes.HasPrefix(b[start:], []byte("\n")), bytes.HasPrefix(b[start:], []byte("\r")):
			start++
		default:
			continue
		}
		end := bytes.Index(b[start:], []byte("endstream"))
		if end < 0 {
			end = len(b)
		} else {
			end += start
		}
		n++
		dict := b[max(0, k-2048):k]
		if d := bytes.LastIndex(dict, []byte("obj")); d >= 0 {
			dict = dict[d:]
		}
		data := b[start:end]
		if bytes.Contains(dict, []byte("/FlateDecode")) || bytes.Contains(dict, []byte("/Fl ")) || bytes.Contains(dict, []byte("/Fl/")) || bytes.Contains(dict, []byte("/Fl]")) {
			data = s.inflate(data, budget)
		}
		snl, sj := pdfStrings(data)
		out = append(out, data, snl, sj)
		if bytes.Contains(data, []byte("begincmap")) && len(maps) < maxCMaps {
			if m := parseCMap(data); m != nil {
				maps = append(maps, m)
			}
		} else if strs := pdfStringList(data); len(strs) > 0 {
			shown = append(shown, strs)
		}
		i = end
	}
	return append(out, s.cidTexts(maps, shown, budget)...)
}

// inflate undoes FlateDecode: zlib (ISO 32000-1, 7.4.4), or raw deflate as
// some writers make it, within the budget.
func (s *scrubber) inflate(z []byte, budget *int) []byte {
	if zr, err := zlib.NewReader(bytes.NewReader(z)); err == nil {
		if out := s.readLimited(zr, maxFileEntry, budget); len(out) > 0 {
			return out
		}
	}
	return s.readLimited(flate.NewReader(bytes.NewReader(z)), maxFileEntry, budget)
}

// pdfStrings decodes the literal and hex strings in PDF bytes (ISO 32000-1,
// 7.3.4): one per line, and run together.
func pdfStrings(b []byte) (nl, joined []byte) {
	for _, str := range pdfStringList(b) {
		if len(str) >= 2 && str[0] == 0xFE && str[1] == 0xFF {
			str = utf16BE(str[2:])
		}
		nl = append(append(nl, str...), '\n')
		joined = append(joined, str...)
	}
	return nl, joined
}

// pdfLiteral reads a literal string from b[i:], just after its "(", and
// returns it decoded and the index past its ")".
func pdfLiteral(b []byte, i int) ([]byte, int) {
	var out []byte
	depth := 0
	for ; i < len(b); i++ {
		c := b[i]
		switch c {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return out, i + 1
			}
			depth--
		case '\\':
			if i+1 >= len(b) {
				return out, len(b)
			}
			i++
			switch e := b[i]; e {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case '\r':
				if i+1 < len(b) && b[i+1] == '\n' {
					i++
				}
				continue
			case '\n':
				continue
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for k := 0; k < 2 && i+1 < len(b) && b[i+1] >= '0' && b[i+1] <= '7'; k++ {
						i++
						v = v*8 + int(b[i]-'0')
					}
					c = byte(v)
				} else {
					c = e
				}
			}
		}
		out = append(out, c)
	}
	return out, len(b)
}

// pdfHex decodes a hex string's digits, white space ignored and a missing
// last digit read as 0. ok is false when it holds anything else.
func pdfHex(h []byte) ([]byte, bool) {
	var out []byte
	var hi byte
	half := false
	for _, c := range h {
		switch {
		case ishexByte(c):
			if half {
				out = append(out, hi<<4|unhex(c))
			} else {
				hi = unhex(c)
			}
			half = !half
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == 0:
		default:
			return nil, false
		}
	}
	if half {
		out = append(out, hi<<4)
	}
	return out, true
}

// utf16BE decodes big-endian UTF-16, as a PDF text string with a byte order
// mark is written.
func utf16BE(b []byte) []byte {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return []byte(string(utf16.Decode(u)))
}
