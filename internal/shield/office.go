package shield

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/xml"
	"errors"
	"hash/crc32"
	"io"
	"mime"
	"net/mail"
	"net/textproto"
	"path"
	"regexp"
	"sort"
	"strings"
)

const (
	maxMembers = 2000     // files in one archive
	maxMember  = 48 << 20 // one unpacked file
)

type member struct {
	name string
	data []byte
}

var errBomb = errors.New("too large")

// zip rebuilds an archive. An Office document is rebuilt as a document, any
// other archive member by member with the same rules as an attachment.
func (c *cleaner) zip(name, shown string, raw []byte, depth int, withhold func(string) (*file, error)) (*file, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return withhold("the archive is broken, so what is in it can't be told")
	}
	if len(zr.File) > maxMembers {
		return withhold("the archive holds too many files to check")
	}
	if !zipAgrees(raw, zr) {
		return withhold("the archive lists its files in two ways that don't agree, so different programs would see different files in it")
	}
	seen := map[string]bool{}
	var ms []member
	var locked []string // members with a password, which nobody can look into
	total := 0
	for _, f := range zr.File {
		n := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(f.Name, "\\", "/")), "/")
		if strings.HasSuffix(f.Name, "/") || n == "" {
			continue
		}
		// Two files under one name, or a name that climbs out of the folder:
		// programs disagree on which one they open.
		if seen[strings.ToLower(n)] || strings.Contains("/"+strings.ReplaceAll(f.Name, "\\", "/")+"/", "/../") {
			return withhold("the archive was built so that different programs see different files in it")
		}
		seen[strings.ToLower(n)] = true
		if f.Flags&1 != 0 {
			locked = append(locked, n)
			continue
		}
		data, err := unpack(f)
		if err != nil {
			return withhold("the archive could not be unpacked safely")
		}
		if total += len(data); total > maxMember*3/2 {
			return withhold("the archive unpacks to far more than its size, which can jam a computer")
		}
		if err := c.grow(len(data)); err != nil {
			return withhold("the archive unpacks to far more than its size, which can jam a computer")
		}
		ms = append(ms, member{n, data})
	}
	// A file with a password is taken out, and the others are read as usual:
	// one locked file must not carry the rest past the checks.
	office := seen["[content_types].xml"] || len(ms) > 0 && ms[0].name == "mimetype"
	if len(locked) > 0 && (len(ms) == 0 || office) {
		return withhold("the archive has a password, so nobody could look inside")
	}
	for _, n := range locked {
		c.rep.Active++
		c.rep.note(Withheld, or(path.Base(n), "file"), "it is in the archive "+shown+" with a password, so nobody could look inside")
	}
	if seen["[content_types].xml"] {
		return c.ooxml(name, shown, ms, withhold)
	}
	if len(ms) > 0 && ms[0].name == "mimetype" && bytes.HasPrefix(ms[0].data, []byte("application/vnd.oasis.opendocument")) {
		return c.odf(name, shown, ms, withhold)
	}
	if seen["androidmanifest.xml"] || seen["meta-inf/manifest.mf"] {
		return withhold("it is an app or a Java program")
	}
	clean, all, tooMany, err := c.members(ms, depth)
	switch {
	case err != nil:
		return nil, err
	case tooMany:
		return withhold("the archive holds too many files to check")
	case !all:
		return withhold("every file in the archive runs as a program or could not be checked")
	}
	b, err := pack(clean)
	if err != nil {
		return nil, err
	}
	return &file{name: safeName(name, "attachment", ".zip"), mime: "application/zip", data: b}, nil
}

// zipAgrees checks every member's local header against the central
// directory (APPNOTE.TXT 4.3.7 and 4.3.12): the same name, password flag and
// method. Programs that read the local headers one after the other then see
// the same files as this reader. A local header in the bytes between the
// members would be a file only those programs see.
func zipAgrees(raw []byte, zr *zip.Reader) bool {
	type span struct{ from, to int64 }
	spans := make([]span, 0, len(zr.File))
	budget := int64(16 << 20) // bytes searched for local headers, for all members
	size := int64(len(raw))
	for _, f := range zr.File {
		data, err := f.DataOffset()
		n := int64(len(f.Name))
		if err != nil || data < 30+n || data > size {
			return false
		}
		// The local header is 30 bytes, the name and extra fields of up to
		// 65535 bytes, so it starts at most that far before the data.
		at, lo, hi := int64(-1), max(0, data-30-n-65535), data-30-n+4
		for hi > lo && at < 0 {
			if budget -= hi - lo; budget < 0 {
				return false
			}
			k := int64(bytes.LastIndex(raw[lo:hi], []byte("PK\x03\x04")))
			if k < 0 {
				break
			}
			k += lo
			if k+30 <= size && int64(le16(raw[k+26:])) == n && k+30+n+int64(le16(raw[k+28:])) == data {
				at = k
			}
			hi = k + 3
		}
		if at < 0 || le16(raw[at+6:])&1 != f.Flags&1 || le16(raw[at+8:]) != f.Method || string(raw[at+30:at+30+n]) != f.Name {
			return false
		}
		end := data + int64(f.CompressedSize64)
		if f.CompressedSize64 > uint64(size) || end > size {
			return false
		}
		if f.Flags&8 != 0 {
			end = min(size, end+24) // a data descriptor follows the data
		}
		spans = append(spans, span{at, end})
	}
	// The central directory starts where the end record says, counted back
	// from the end record itself, as Go and other readers do with a prefix.
	stop := size
	if e := int64(bytes.LastIndex(raw[max(0, size-65557):], []byte("PK\x05\x06"))); e >= 0 {
		e += max(0, size-65557)
		if e+22 <= size {
			if cd := e - int64(le32(raw[e+12:])); cd >= 0 && le32(raw[e+12:]) != 0xffffffff {
				stop = cd
			}
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].from < spans[j].from })
	at := int64(0)
	for _, s := range append(spans, span{stop, stop}) {
		if s.from > at && s.from <= size && bytes.Contains(raw[at:s.from], []byte("PK\x03\x04")) {
			return false
		}
		at = max(at, s.to)
	}
	return true
}

func le16(b []byte) uint16 { return uint16(b[0]) | uint16(b[1])<<8 }
func le32(b []byte) uint32 { return uint32(le16(b)) | uint32(le16(b[2:]))<<16 }

func unpack(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > maxMember {
		return nil, errBomb
	}
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, maxMember+1))
	if err == nil && len(b) > maxMember {
		err = errBomb
	}
	return b, err
}

// pack writes an archive. Each member's sizes and checksum are in its
// local header, with no data descriptor, and every member has a real date
// (1 January 1980, the first an MS-DOS date can hold). The OpenDocument
// packages standard (part 2, section 3.3) needs a mimetype member first,
// stored, with no extra field: readers find the type at byte 38. Members
// keep their order, so it stays first.
func pack(ms []member) ([]byte, error) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, m := range ms {
		h := &zip.FileHeader{Name: m.name, Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(m.data), UncompressedSize64: uint64(len(m.data)),
			CreatorVersion: 20, ReaderVersion: 20, ModifiedDate: 1<<5 | 1}
		if !ascii([]byte(m.name)) {
			h.Flags |= 0x800 // the name is UTF-8 (APPNOTE.TXT 4.4.4, bit 11)
		}
		data := m.data
		if m.name == "mimetype" {
			h.Method = zip.Store
		} else {
			var z bytes.Buffer
			fw, err := flate.NewWriter(&z, flate.DefaultCompression)
			if err != nil {
				return nil, err
			}
			if _, err := fw.Write(m.data); err != nil {
				return nil, err
			}
			if err := fw.Close(); err != nil {
				return nil, err
			}
			data = z.Bytes()
		}
		h.CompressedSize64 = uint64(len(data))
		f, err := w.CreateRaw(h)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(data); err != nil {
			return nil, err
		}
	}
	err := w.Close()
	return b.Bytes(), err
}

// Endings of documents with macros, and what the document is without them.
var macroEnding = map[string]bool{"docm": true, "dotm": true, "xlsm": true, "xltm": true, "xlsb": true, "xlam": true, "pptm": true, "potm": true, "ppsm": true, "ppam": true, "sldm": true}

var plainEnding = map[string]string{"docm": "docx", "dotm": "dotx", "xlsm": "xlsx", "xltm": "xltx", "pptm": "pptx", "potm": "potx", "ppsm": "ppsx"}

var plainMain = strings.NewReplacer(
	"application/vnd.ms-word.document.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
	"application/vnd.ms-word.template.macroEnabledTemplate.main+xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
	"application/vnd.ms-excel.sheet.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
	"application/vnd.ms-excel.template.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
	"application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
	"application/vnd.ms-powerpoint.template.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
	"application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
)

var (
	doctypeRe = regexp.MustCompile(`(?i)<!(DOCTYPE|ENTITY)`)
	relRe     = regexp.MustCompile(`(?s)<(?:\w+:)?Relationship\b(?:[^>"']|"[^"]*"|'[^']*')*>`)
	typeRe    = regexp.MustCompile(`(?s)<(?:\w+:)?(?:Override|Default)\b(?:[^>"']|"[^"]*"|'[^']*')*>`)
	xattrRe   = regexp.MustCompile(`(?s)([\w:]+)\s*=\s*("[^"]*"|'[^']*')`)
	instrRe   = regexp.MustCompile(`(?s)(<(?:\w+:)?instrText\b(?:[^>"']|"[^"]*"|'[^']*')*>)(.*?)(</(?:\w+:)?instrText>)`)
	simpleRe  = regexp.MustCompile(`(?s)(\binstr\s*=\s*)("[^"]*"|'[^']*')`)
	// Formulas are in cells (f), defined names, data validation (formula1,
	// formula2), conditional formatting (formula) and charts and Excel 2010
	// extensions (c:f, xm:f), ECMA-376 part 1, 18.2.5, 18.3.1.32, 18.3.1.10.
	formulaRe = regexp.MustCompile(`(?s)(<((?:\w+:)?(?:f|definedName|formula|formula1|formula2))\b(?:[^>"']|"[^"]*"|'[^']*')*>)(.*?)(</(?:\w+:)?(?:f|definedName|formula|formula1|formula2)>)`)
	ddeAttrRe = regexp.MustCompile(`(ddeService|ddeTopic|progId)\s*=\s*("[^"]*"|'[^']*')`)
	fieldRe   = regexp.MustCompile(`(?i)\b(DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|IMPORT|LINK|MACROBUTTON|GOTOBUTTON|DATABASE)\b`)
	callRe    = regexp.MustCompile(`(?i)\b(CALL|EXEC|REGISTER|WEBSERVICE|FILTERXML|RTD|IMAGE)\s*\(|\w+\|'?[^!<]{0,200}'?!`)
)

// nowhere replaces an outside address. RFC 2606 reserves .invalid, so it
// never leads to a computer, and the document still opens because the
// relationship is still there.
const nowhere = "http://removed.invalid/"

// ooxml rebuilds a .docx, .xlsx or .pptx without macros, controls, outside
// templates and fields that start programs or load files.
func (c *cleaner) ooxml(name, shown string, ms []member, withhold func(string) (*file, error)) (*file, error) {
	gone := map[string]bool{}
	what := map[string]bool{}
	types := partTypes(ms)
	if macroSheets(ms, types) {
		return withhold("the workbook has old Excel 4 macros, which are small programs")
	}
	chunks := importedParts(ms)
	var kept []member
	for _, m := range ms {
		low := strings.ToLower(m.name)
		base := path.Base(low)
		switch ct := types.of(low); {
		case chunks[low] || shownKind(ct, base) != "":
			// Word imports these and shows them in the document, so they are
			// cleaned like attachments of their kind.
			d, err := c.chunk(shownKind(ct, base), shown, m.data, what)
			if err != nil {
				return nil, err
			}
			m.data = d
		case strings.Contains(ct, "vbaproject"):
			gone[low] = true
			what["macros"] = true
			continue
		case strings.HasPrefix(base, "vbaproject") || base == "vbadata.xml" || strings.Contains(low, "customui/"):
			gone[low] = true
			what["macros"] = true
			continue
		case strings.Contains(low, "/macrosheets/") || strings.Contains(low, "/dialogsheets/"):
			return withhold("the workbook has old Excel 4 macros, which are small programs")
		case strings.Contains(low, "/activex/"):
			if strings.HasSuffix(low, ".bin") {
				m.data = nil
				what["controls"] = true
			}
		case strings.Contains(low, "/embeddings/"):
			inner, err := c.embedded(base, m.data)
			if err != nil {
				return nil, err
			}
			if inner == nil {
				what["built-in files"] = true
			}
			m.data = inner
		case strings.Contains(low, "/media/"):
			if k := sniff(m.data); k == "png" || k == "jpeg" || k == "gif" {
				p, err := picture(k, m.data)
				switch {
				case err != nil:
					m.data = blank
					what["broken pictures"] = true
				case p != nil:
					m.data = p
				}
			} else if k == "exe" || k == "disk" {
				return withhold("the document has a program built in")
			}
		case strings.HasSuffix(low, ".xml") || strings.HasSuffix(low, ".rels") || strings.HasSuffix(low, ".vml") || types.xml(low) || startsXML(m.data) && wellFormed(m.data):
			// OPC lets a part have any name: its content type says what it
			// is, so a document part named .dat is checked too.
			if len(m.data) >= 2 && (m.data[0] == 0xff && m.data[1] == 0xfe || m.data[0] == 0xfe && m.data[1] == 0xff) || bytes.IndexByte(m.data, 0) >= 0 || oddEncoding(m.data) {
				m.data = []byte(utf16Text(m.data))
				if m.data == nil || bytes.IndexByte(m.data, 0) >= 0 {
					return withhold("the document hides part of its text from checks")
				}
			}
			if doctypeRe.Match(m.data) || !wellFormed(m.data) {
				return withhold("the document is broken, or was built to confuse the program that opens it")
			}
			m.data = c.officeXML(low, m.data, what)
			if strings.HasPrefix(low, "xl/") {
				m.data = dataSources(m.data, what)
			}
		default:
			if k := sniff(m.data); k == "exe" || k == "disk" {
				return withhold("the document has a program built in")
			}
		}
		kept = append(kept, m)
	}
	for i, m := range kept {
		low := strings.ToLower(m.name)
		switch {
		case strings.HasSuffix(low, ".rels"):
			kept[i].data = c.rels(m.name, m.data, gone, what)
		case low == "[content_types].xml":
			s := plainMain.Replace(string(m.data))
			s = typeRe.ReplaceAllStringFunc(s, func(t string) string {
				a := attrs(t)
				if gone[strings.ToLower(strings.TrimPrefix(a["PartName"], "/"))] || strings.Contains(strings.ToLower(a["ContentType"]), "vbaproject") {
					return ""
				}
				return t
			})
			kept[i].data = []byte(s)
		}
	}
	b, err := pack(kept)
	if err != nil {
		return nil, err
	}
	if len(what) > 0 {
		c.rep.Active += len(what)
		c.rep.note(Cleaned, shown, "removed from the document: "+list(what))
	}
	ext := ending(name)
	switch p, ok := plainEnding[ext]; {
	case ok:
		ext = p
	case ext == "xlsb":
		// A binary workbook without macros is an ordinary workbook. Its
		// formulas are not XML, so they can't be read here.
		c.rep.note(Unchecked, shown, "formulas in a binary workbook can't be checked here")
	case macroEnding[ext] && what["macros"]:
		return withhold("a ." + ext + " file is made to run macros, which are small programs")
	}
	if ext == "" {
		ext = "docx"
	}
	return &file{name: safeName(name, "document", "."+ext), mime: "application/octet-stream", data: b}, nil
}

// importedParts are the parts an altChunk relationship names (ECMA-376
// part 1, 17.17.2.1): content Word imports from another format.
func importedParts(ms []member) map[string]bool {
	out := map[string]bool{}
	for _, m := range ms {
		low := strings.ToLower(m.name)
		if !strings.HasSuffix(low, ".rels") {
			continue
		}
		dir := path.Dir(path.Dir(m.name))
		for _, r := range relRe.FindAllString(string(m.data), -1) {
			a := attrs(r)
			if !strings.EqualFold(path.Base(a["Type"]), "aFChunk") || strings.EqualFold(a["TargetMode"], "External") {
				continue
			}
			t := a["Target"]
			full := strings.TrimPrefix(path.Clean(path.Join("/", dir, t)), "/")
			if strings.HasPrefix(t, "/") {
				full = strings.TrimPrefix(path.Clean(t), "/")
			}
			out[strings.ToLower(full)] = true
		}
	}
	return out
}

// shownKind is the kind of a part that an Office program shows as a page:
// "html", "mht" or "rtf", by its content type or name, or "".
func shownKind(ct, base string) string {
	ct, _, _ = strings.Cut(ct, ";")
	switch ct = strings.TrimSpace(ct); {
	case ct == "text/html" || ct == "application/xhtml+xml":
		return "html"
	case ct == "message/rfc822" || ct == "multipart/related" || ct == "application/x-mimearchive":
		return "mht"
	case ct == "application/rtf" || ct == "text/rtf":
		return "rtf"
	}
	switch ending(base) {
	case "htm", "html", "xhtml", "xht":
		return "html"
	case "mht", "mhtml":
		return "mht"
	case "rtf":
		return "rtf"
	}
	return ""
}

// chunk cleans a part that is shown as a page inside a document. kind ""
// is a part an altChunk names whose format is not one of those: it is
// judged by its content.
func (c *cleaner) chunk(kind, shown string, d []byte, what map[string]bool) ([]byte, error) {
	if kind == "" {
		switch k := sniff(d); {
		case k == "rtf":
			kind = "rtf"
		case k == "" && looksText(d) && pageRe.MatchString(strings.ToLower(string(d[:min(len(d), 4096)]))):
			kind = "html"
		case k == "" && looksText(d) && bytes.Contains(bytes.ToLower(d[:min(len(d), 4096)]), []byte("content-type:")):
			kind = "mht"
		case k == "" && looksText(d):
			return d, nil // plain text
		default:
			what["built-in files"] = true
			return nil, nil
		}
	}
	// An imported page is part of the document, not the text of the mail.
	c.attached++
	defer func() { c.attached-- }()
	switch kind {
	case "html":
		before := c.rep.Active + c.rep.Remote + c.rep.Sheets
		s := c.html(toUTF8(d, "", true), shown)
		if c.rep.Active+c.rep.Remote+c.rep.Sheets > before {
			what["web content that loads or runs something"] = true
		}
		return append([]byte("\xef\xbb\xbf"), s...), nil // the mark tells Word the text is UTF-8
	case "rtf":
		if rtfObject.Match(d) {
			what["built-in files"] = true
			return []byte(`{\rtf1 }`), nil
		}
		if out, ok := c.rtf(d, what); ok {
			return out, nil
		}
		what["web content that loads or runs something"] = true
		return []byte(`{\rtf1 }`), nil
	}
	// A web archive is a mail in all but name (RFC 2557).
	m, err := mail.ReadMessage(bytes.NewReader(d))
	if err == nil {
		var body []byte
		if body, err = io.ReadAll(m.Body); err == nil {
			before := c.rep.Active + c.rep.Remote + c.rep.Sheets + len(c.rep.Notes)
			p, err := c.part(textproto.MIMEHeader(m.Header), body, maxDepth-2)
			if err != nil {
				return nil, err
			}
			if p != nil {
				if c.rep.Active+c.rep.Remote+c.rep.Sheets+len(c.rep.Notes) > before {
					what["web content that loads or runs something"] = true
				}
				var b bytes.Buffer
				b.WriteString("MIME-Version: 1.0\r\n")
				for _, f := range contentFields {
					if v := p.head.Get(f); v != "" {
						b.WriteString(f + ": " + v + "\r\n")
					}
				}
				b.WriteString("\r\n")
				b.Write(p.body)
				return b.Bytes(), nil
			}
		}
	}
	what["web content that loads or runs something"] = true
	return []byte("MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body></body></html>\r\n"), nil
}

// blank is a 1 by 1 picture that stands in for a broken one.
var blank = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

// embedded cleans a workbook behind a chart. Any other built-in file, which
// opens with one click past the usual warnings, is emptied.
func (c *cleaner) embedded(base string, data []byte) ([]byte, error) {
	if sniff(data) != "zip" || c.parts > maxParts {
		return nil, nil
	}
	c.parts += 10
	f, err := c.zip(base, base, data, maxDepth, func(string) (*file, error) { return nil, nil })
	if err != nil || f == nil {
		return nil, err
	}
	return f.data, nil
}

func (c *cleaner) officeXML(low string, b []byte, what map[string]bool) []byte {
	s := string(b)
	// Fields can be cut into pieces, so they are judged joined together.
	if ps := instrRe.FindAllStringSubmatch(s, -1); len(ps) > 0 {
		var tight, spaced strings.Builder
		for _, p := range ps {
			v := unesc(p[2])
			tight.WriteString(v)
			spaced.WriteString(" " + v)
		}
		if badField(tight.String()) || badField(spaced.String()) {
			what["fields that load or start something"] = true
			s = instrRe.ReplaceAllString(s, "$1$3")
		} else if c.mailField(tight.String()) || c.mailField(spaced.String()) {
			what["mail links that would write from your own address"] = true
			s = instrRe.ReplaceAllString(s, "$1$3")
		}
	}
	s = simpleRe.ReplaceAllStringFunc(s, func(m string) string {
		p := simpleRe.FindStringSubmatch(m)
		if badField(unesc(p[2][1 : len(p[2])-1])) {
			what["fields that load or start something"] = true
			return p[1] + `""`
		}
		if c.mailField(unesc(p[2][1 : len(p[2])-1])) {
			what["mail links that would write from your own address"] = true
			return p[1] + `""`
		}
		return m
	})
	if strings.HasPrefix(low, "xl/") {
		s = formulaRe.ReplaceAllStringFunc(s, func(m string) string {
			p := formulaRe.FindStringSubmatch(m)
			bad := ""
			switch v := unesc(p[3]); {
			case callRe.MatchString(v):
				bad = "formulas that load or start something"
			case c.mailField(v):
				bad = "mail links that would write from your own address"
			}
			if bad == "" {
				return m
			}
			what[bad] = true
			if tag := p[2]; tag == "f" || strings.HasSuffix(tag, ":f") && !strings.HasPrefix(tag, "xm:") && !strings.HasPrefix(tag, "c:") {
				return "" // the cell keeps the value it last showed
			}
			// A name, rule or series must keep a formula: the empty text.
			return p[1] + "&quot;&quot;" + p[4]
		})
		if strings.HasPrefix(low, "xl/externallinks/") && ddeAttrRe.MatchString(s) {
			what["links to other programs"] = true
			s = ddeAttrRe.ReplaceAllString(s, `$1="removed"`)
		}
	}
	return []byte(s)
}

var (
	refreshRe = regexp.MustCompile(`(\srefreshOnLoad\s*=\s*)(?:"\s*(?:1|true)\s*"|'\s*(?:1|true)\s*')`)
	sourceRe  = regexp.MustCompile(`(\s(?:url|odcFile|sourceFile|connection|command)\s*=\s*)(?:"[^"]+"|'[^']+')`)
)

// dataSources keeps a workbook from loading data by itself when it opens:
// a web query, a database or text file connection, an ODC file, or a pivot
// table that refreshes on load (ECMA-376 part 1, 18.13 and 18.10). The
// sources are emptied and nothing refreshes on its own. The sheets keep the
// values they last showed.
func dataSources(b []byte, what map[string]bool) []byte {
	if refreshRe.Match(b) {
		what["data that loads from elsewhere when the file opens"] = true
		b = refreshRe.ReplaceAll(b, []byte(`${1}"0"`))
	}
	if (bytes.Contains(b, []byte("<connection")) || bytes.Contains(b, []byte(":connection"))) && sourceRe.Match(b) {
		what["data that loads from elsewhere when the file opens"] = true
		b = sourceRe.ReplaceAll(b, []byte(`${1}""`))
	}
	return b
}

// badField leaves alone what nearly every document has, such as page numbers
// and tables of contents. LINK and INCLUDEPICTURE count only with a target.
func badField(s string) bool {
	for _, m := range fieldRe.FindAllStringSubmatchIndex(s, -1) {
		w := strings.ToUpper(s[m[2]:m[3]])
		rest := strings.TrimSpace(s[m[3]:])
		if (w == "LINK" || w == "IMPORT" || w == "DATABASE" || w == "GOTOBUTTON") && strings.TrimSpace(s[:m[2]]) != "" {
			continue // a word in some other field, not the field's own name
		}
		if rest != "" {
			return true
		}
	}
	return false
}

func (c *cleaner) rels(name string, b []byte, gone, what map[string]bool) []byte {
	dir := path.Dir(path.Dir(name))
	return []byte(relRe.ReplaceAllStringFunc(string(b), func(r string) string {
		a := attrs(r)
		t := a["Target"]
		kind := strings.ToLower(path.Base(a["Type"]))
		full := strings.ToLower(strings.TrimPrefix(path.Clean(path.Join("/", dir, t)), "/"))
		if strings.HasPrefix(t, "/") {
			full = strings.ToLower(strings.TrimPrefix(path.Clean(t), "/"))
		}
		if gone[full] || kind == "vbaproject" || kind == "wordvbadata" {
			return ""
		}
		if !strings.EqualFold(a["TargetMode"], "External") && !strings.Contains(t, "://") && !strings.HasPrefix(t, `\\`) {
			return r
		}
		low := strings.ToLower(urlPrep(t))
		if kind == "hyperlink" && strings.HasPrefix(low, "mailto:") {
			// A mail link would make the owner's mail app write from the
			// owner's own address, as in a page.
			if nt, mail := c.mailText(t); mail && nt != t {
				if nt == "" {
					what["mail links that would write from your own address"] = true
					nt = nowhere
				}
				return setTarget(r, nt)
			}
			return r
		}
		if kind == "hyperlink" && (strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "mailto:") || strings.HasPrefix(low, "#")) {
			return r
		}
		if low == nowhere {
			return r
		}
		what["links that load files from elsewhere"] = true
		return setTarget(r, nowhere)
	}))
}

var xmlAttr = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")

// setTarget writes t as the Target of a Relationship element.
func setTarget(r, t string) string {
	return xattrRe.ReplaceAllStringFunc(r, func(m string) string {
		if k, _, _ := strings.Cut(m, "="); strings.TrimSpace(k) == "Target" {
			return `Target="` + xmlAttr.Replace(t) + `"`
		}
		return m
	})
}

// mailField reports a HYPERLINK field or formula that writes mail, which
// with a start address would write from the owner's own address.
func (c *cleaner) mailField(s string) bool {
	low := strings.ToLower(s)
	return c.opt.Start != nil && strings.Contains(low, "hyperlink") && strings.Contains(low, "mailto:")
}

// odf rebuilds a LibreOffice document without its macros.
func (c *cleaner) odf(name, shown string, ms []member, withhold func(string) (*file, error)) (*file, error) {
	what := map[string]bool{}
	var kept []member
	for _, m := range ms {
		low := strings.ToLower(m.name)
		if strings.HasPrefix(low, "basic/") || strings.HasPrefix(low, "scripts/") || strings.HasPrefix(low, "dialogs/") {
			what["macros"] = true
			continue
		}
		if strings.HasSuffix(low, ".xml") && (doctypeRe.Match(m.data) || !wellFormed(m.data)) {
			return withhold("the document is broken, or was built to confuse the program that opens it")
		}
		if k := sniff(m.data); k == "exe" || k == "disk" || k == "ole" && strings.HasPrefix(low, "object") {
			return withhold("the document has another program's file built in")
		}
		if low == "content.xml" || low == "styles.xml" || low == "settings.xml" {
			d, err := c.odfXML(m.data, what)
			if err != nil {
				return withhold("the document is broken, or was built to confuse the program that opens it")
			}
			m.data = d
		}
		kept = append(kept, m)
	}
	for i, m := range kept {
		if m.name == "META-INF/manifest.xml" {
			kept[i].data = manifestRe.ReplaceAll(m.data, nil)
		}
	}
	b, err := pack(kept)
	if err != nil {
		return nil, err
	}
	if len(what) > 0 {
		c.rep.Active += len(what)
		c.rep.note(Cleaned, shown, "removed from the document: "+list(what))
	}
	mt, end := odfType(string(ms[0].data))
	return &file{name: safeName(name, "document", end), mime: mt, data: b}, nil
}

// odfEndings are the OpenDocument kinds and their endings (ODF 1.3 part 2,
// appendix C). The name always gets the ending of what the file is, so it
// never opens as something else.
var odfEndings = map[string]string{
	"application/vnd.oasis.opendocument.text": ".odt", "application/vnd.oasis.opendocument.text-template": ".ott",
	"application/vnd.oasis.opendocument.spreadsheet": ".ods", "application/vnd.oasis.opendocument.spreadsheet-template": ".ots",
	"application/vnd.oasis.opendocument.presentation": ".odp", "application/vnd.oasis.opendocument.presentation-template": ".otp",
	"application/vnd.oasis.opendocument.graphics": ".odg", "application/vnd.oasis.opendocument.graphics-template": ".otg",
	"application/vnd.oasis.opendocument.formula": ".odf", "application/vnd.oasis.opendocument.chart": ".odc",
	"application/vnd.oasis.opendocument.text-master": ".odm", "application/vnd.oasis.opendocument.database": ".odb",
}

// odfType reads the mimetype member. Only a known type that reads back the
// same is believed.
func odfType(v string) (string, string) {
	v = strings.TrimSpace(v)
	if mt, params, err := mime.ParseMediaType(v); err == nil && len(params) == 0 && mt == v {
		if end, ok := odfEndings[mt]; ok {
			return mt, end
		}
	}
	return "application/vnd.oasis.opendocument.text", ".odt"
}

// contentTypes is what [Content_Types].xml says about the parts.
type contentTypes struct {
	part map[string]string // lower-case name without the leading slash
	ext  map[string]string // lower-case ending without the dot
}

func partTypes(ms []member) contentTypes {
	t := contentTypes{part: map[string]string{}, ext: map[string]string{}}
	for _, m := range ms {
		if strings.ToLower(m.name) != "[content_types].xml" {
			continue
		}
		for _, e := range typeRe.FindAllString(string(m.data), -1) {
			a := attrs(e)
			ct := strings.ToLower(a["ContentType"])
			if p := a["PartName"]; p != "" {
				t.part[strings.ToLower(strings.TrimPrefix(p, "/"))] = ct
			} else if x := a["Extension"]; x != "" {
				t.ext[strings.ToLower(x)] = ct
			}
		}
	}
	return t
}

// of is the content type of a part.
func (t contentTypes) of(low string) string {
	if ct, ok := t.part[low]; ok {
		return ct
	}
	return t.ext[strings.TrimPrefix(path.Ext(low), ".")]
}

// macroSheets finds Excel 4 macro sheets and dialog sheets by their content
// type or their relationship, whatever the part is called.
func macroSheets(ms []member, t contentTypes) bool {
	for _, m := range ms {
		low := strings.ToLower(m.name)
		if ct := t.of(low); strings.Contains(ct, "macrosheet") || strings.Contains(ct, "dialogsheet") {
			return true
		}
		if !strings.HasSuffix(low, ".rels") {
			continue
		}
		for _, r := range relRe.FindAllString(string(m.data), -1) {
			switch strings.ToLower(path.Base(attrs(r)["Type"])) {
			case "xlmacrosheet", "xlintlmacrosheet", "macrosheet", "dialogsheet", "xldialogsheet":
				return true
			}
		}
	}
	return false
}

// xml reports a part whose content type is a kind of XML.
func (t contentTypes) xml(low string) bool {
	ct := t.of(low)
	// Only the type itself: "openxmlformats" in a font's type is no XML.
	ct, _, _ = strings.Cut(ct, ";")
	ct = strings.TrimSpace(ct)
	return strings.HasSuffix(ct, "+xml") || ct == "application/xml" || ct == "text/xml"
}

// startsXML reports data that begins like XML, after an optional mark.
func startsXML(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = bytes.TrimLeft(b, " \t\r\n")
	return len(b) > 0 && b[0] == '<' || len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff)
}

var manifestRe = regexp.MustCompile(`(?s)<manifest:file-entry\b[^>]*manifest:full-path="(?:Basic|Scripts|Dialogs)/[^"]*"[^>]*/>`)

// The namespaces of what acts in an OpenDocument file. XML names a
// namespace by its URI, and any prefix, or none, may stand for it
// (Namespaces in XML 1.0, section 6), so they are matched by URI.
const (
	nsXlink  = "http://www.w3.org/1999/xlink"
	nsScript = "urn:oasis:names:tc:opendocument:xmlns:script:1.0"
	nsOffice = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
)

// odfXML takes the scripts out of an OpenDocument XML part, office:scripts
// and script:event-listener, and gives every xlink:href that is not a web
// link or a part of the document a target that leads nowhere. A mail link
// goes to the start address. Everything else stays byte for byte.
func (c *cleaner) odfXML(b []byte, what map[string]bool) ([]byte, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	type frame struct {
		ns         map[string]string
		start      int
		drop, kids bool
	}
	var stack []frame
	resolve := func(prefix string) (string, bool) {
		for i := len(stack) - 1; i >= 0; i-- {
			if u, ok := stack[i].ns[prefix]; ok {
				return u, true
			}
		}
		return "", prefix == "" // no default namespace: none
	}
	type edit struct {
		from, to int
		with     string
	}
	var edits []edit
	dropping, dropAt := false, 0
	for {
		start := int(d.InputOffset())
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		end := int(d.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) > 1000 {
				return nil, errors.New("too deep")
			}
			f := frame{start: start}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns" {
					if f.ns == nil {
						f.ns = map[string]string{}
					}
					if a.Name.Space == "xmlns" {
						f.ns[a.Name.Local] = a.Value
					} else {
						f.ns[""] = a.Value
					}
				}
			}
			if dropping {
				stack[dropAt].kids = true
			}
			stack = append(stack, f)
			if dropping {
				continue
			}
			// The usual prefixes count too, whatever they are bound to, for
			// a reader that goes by them.
			uri, _ := resolve(t.Name.Space)
			if (uri == nsScript || t.Name.Space == "script") && t.Name.Local == "event-listener" || (uri == nsOffice || t.Name.Space == "office") && t.Name.Local == "scripts" {
				stack[len(stack)-1].drop, dropping, dropAt = true, true, len(stack)-1
				continue
			}
			changed := false
			for i, a := range t.Attr {
				if a.Name.Local != "href" || a.Name.Space == "" || a.Name.Space == "xmlns" {
					continue
				}
				if uri, _ := resolve(a.Name.Space); uri != nsXlink && a.Name.Space != "xlink" {
					continue
				}
				// A link is followed when someone clicks it. Any other element
				// loads what it names: a section, an object, a picture.
				link := t.Name.Local == "a" || strings.HasPrefix(t.Name.Local, "area-")
				if v, ok := c.odfLink(a.Value, link, what); !ok {
					t.Attr[i].Value, changed = v, true
				}
			}
			if changed {
				edits = append(edits, edit{start, end, startTag(t, bytes.HasSuffix(b[start:end], []byte("/>")))})
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errors.New("unbalanced")
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if f.drop {
				dropping = false
				// LibreOffice writes an empty office:scripts into every file.
				if f.kids || t.Name.Local == "event-listener" {
					edits = append(edits, edit{f.start, end, ""})
					what["automatic actions"] = true
				}
			}
		}
	}
	if len(edits) == 0 {
		return b, nil
	}
	var o bytes.Buffer
	at := 0
	for _, e := range edits {
		if e.from < at || e.to > len(b) {
			return nil, errors.New("overlapping edits")
		}
		o.Write(b[at:e.from])
		o.WriteString(e.with)
		at = e.to
	}
	o.Write(b[at:])
	return o.Bytes(), nil
}

// odfLink judges the target of an xlink:href. ok is true when it stays,
// otherwise v is what it becomes.
func (c *cleaner) odfLink(href string, link bool, what map[string]bool) (string, bool) {
	v := strings.ToLower(urlPrep(href))
	if strings.HasPrefix(v, "mailto:") {
		if nt, mail := c.mailText(href); mail {
			if nt == "" {
				what["mail links that would write from your own address"] = true
				nt = nowhere
			}
			return nt, nt == href
		}
		return href, true
	}
	if (strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")) && !link && v != nowhere {
		// A section, object or picture from another site loads when the
		// document opens (ODF 1.3 part 3, xlink:show="embed").
		what["links that load files from elsewhere"] = true
		return nowhere, false
	}
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") || !strings.Contains(v, ":") && !strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "..") && !strings.HasPrefix(v, `\\`) {
		return href, true
	}
	what["links that start something"] = true
	return nowhere, false
}

// startTag writes a start tag again from its name and attributes, as they
// were written, prefixes included.
func startTag(t xml.StartElement, empty bool) string {
	name := func(n xml.Name) string {
		if n.Space != "" {
			return n.Space + ":" + n.Local
		}
		return n.Local
	}
	var b strings.Builder
	b.WriteString("<" + name(t.Name))
	for _, a := range t.Attr {
		b.WriteString(" " + name(a.Name) + `="` + attrText.Replace(a.Value) + `"`)
	}
	if empty {
		b.WriteString("/")
	}
	b.WriteString(">")
	return b.String()
}

// attrText escapes an attribute value. Tabs and line breaks are written as
// references, since a reader turns the bare ones into spaces (XML 1.0,
// section 3.3.3).
var attrText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "\t", "&#9;", "\n", "&#10;", "\r", "&#13;")

func attrs(t string) map[string]string {
	m := map[string]string{}
	for _, a := range xattrRe.FindAllStringSubmatch(t, -1) {
		m[a[1]] = unesc(a[2][1 : len(a[2])-1])
	}
	return m
}

func unesc(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	var o struct {
		S string `xml:",chardata"`
	}
	if err := xml.Unmarshal([]byte("<a>"+s+"</a>"), &o); err != nil {
		return s
	}
	return o.S
}

func wellFormed(b []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	for {
		if _, err := d.RawToken(); err == io.EOF {
			return true
		} else if err != nil {
			return false
		}
	}
}

// oddEncoding reports an XML file that names an encoding in which the checks
// below would read something else than the document's program does.
func oddEncoding(b []byte) bool {
	h := strings.ToLower(string(b[:min(len(b), 200)]))
	i := strings.Index(h, "encoding=")
	if i < 0 || !strings.Contains(h[:i], "<?xml") {
		return false
	}
	e := strings.Trim(h[i+9:min(len(h), i+30)], `"'`)
	return !strings.HasPrefix(e, "utf-8") && !strings.HasPrefix(e, "us-ascii") && !strings.HasPrefix(e, "iso-8859-1") && !strings.HasPrefix(e, "windows-1252")
}

// utf16Text reads UTF-16 with a mark. Other encodings come back as nil.
func utf16Text(b []byte) []byte {
	if len(b) < 2 || !(b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
		return nil
	}
	s := toUTF8(b, "utf-16", false)
	s = strings.TrimPrefix(s, "\uFEFF")
	return []byte(regexp.MustCompile(`(?i)encoding\s*=\s*["']utf-16["']`).ReplaceAllString(s, `encoding="UTF-8"`))
}

func list(m map[string]bool) string {
	var ks []string
	for _, k := range []string{"macros", "controls", "built-in files", "web content that loads or runs something", "broken pictures", "fields that load or start something", "formulas that load or start something",
		"mail links that would write from your own address", "links to other programs", "links that load files from elsewhere", "links that start something", "automatic actions"} {
		if m[k] {
			ks = append(ks, k)
		}
	}
	if len(ks) == 0 && len(m) > 0 {
		ks = append(ks, "parts that load or start something") // never an empty list
	}
	return strings.Join(ks, ", ")
}
