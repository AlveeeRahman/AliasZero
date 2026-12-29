package shield

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
)

// file is a rebuilt attachment.
type file struct {
	name, mime, charset string
	data                []byte
}

// runs are file endings that start a program, or change a setting, when
// someone opens them. Nobody needs one in a mail to a support address.
var runs = map[string]bool{}

func init() {
	for _, e := range strings.Fields(`ade adp appinstaller application appref-ms appx appxbundle apk asp aspx bas bat cab cer chm cmd cnt com command cpl crx
		csh desktop der diagcab dll dmg elf exe fxp gadget grp hlp hpj hta htc img inf ins iso isp its jar jnlp js jse ksh lib library-ms lnk mad maf mag mam maq
		mar mas mat mau mav maw mcf mda mdb mde mdt mdw mdz mht mhtml msc msh msh1 msh2 msi msix msixbundle msp mst msu ocx one onepkg ops osd pcd pif pkg pl plg prf prg
		printerexport ps1 ps1xml ps2 psc1 psc2 psd1 psdm1 psm1 pssc pst py pyc pyo pyw pyz pyzw rdp reg rtf-exe run scf scpt scr sct settingcontent-ms search-ms shb shs
		slk sh so sys terminal theme themepack tmp udl url vb vbe vbp vbs vhd vhdx vsmacros vsw vxd webloc website wsb wsc wsf wsh xbap xll xnk xps
		iqy dqy rqy oqy searchconnector-ms osdx wcx vcxproj vcproj csproj vbproj fsproj proj props targets sln vsto xla wiz xpi
		mobileconfig fileloc inetloc ftploc afploc workflow action scptd applescript tool mpkg appimage deb rpm flatpakref`) {
		runs[e] = true
	}
	delete(runs, "cer") // certificates and plain Python are ordinary here
	delete(runs, "der")
	delete(runs, "py")
	delete(runs, "xps")
	delete(runs, "tmp")
	delete(runs, "mat")
}

func ending(name string) string {
	return strings.ToLower(strings.TrimPrefix(path.Ext(strings.TrimRight(name, " .")), "."))
}

// rebuild turns an attachment into a harmless copy of itself. A nil file
// with a nil error means it was taken out.
func (c *cleaner) rebuild(name, mt, cs string, raw []byte, depth int) (*file, error) {
	what := sniff(raw)
	shown := or(name, "attachment")
	withhold := func(why string) (*file, error) {
		c.rep.Active++
		c.rep.note(Withheld, shown, why)
		return nil, nil
	}
	// room hands the document to the scan room, when there is one.
	room := func(kind string) bool {
		if !c.opt.Room || len(raw) > 25<<20 || len(c.rep.Room) >= maxDocs {
			return false
		}
		c.rep.Room = append(c.rep.Room, Doc{shown, kind, raw})
		c.rep.note(Withheld, shown, "it can't be made safe here. A picture copy of its pages follows in a few minutes")
		return true
	}
	keep := func(ext, mt string, data []byte) (*file, error) {
		// A file passed on as it came never keeps a name or type that opens
		// it in a program made for another kind of file.
		if claim := claims[ending(safeName(name, "attachment", ""))]; ext == "" && (claim != "" && claim != what || claim == "" && typeClaims(mt) != "" && typeClaims(mt) != what) {
			ext, mt = trueEnding(what, data)
		}
		if ext == "" && renders[ending(safeName(name, "attachment", ""))] {
			// Never an unchanged file under a name that opens as a page.
			ext, mt = ".bin", "application/octet-stream"
			if looksText(data) {
				ext, mt = ".txt", "text/plain"
			}
		}
		n := safeName(name, "attachment", ext)
		return &file{name: n, mime: mt, data: data}, nil
	}
	// tooLong passes a text file too large to rebuild as plain text.
	tooLong := func() (*file, error) {
		c.rep.note(Unchecked, shown, "it is too large to rebuild here, so it comes as a plain text file")
		return &file{name: safeName(name, "attachment", ".txt"), mime: "text/plain", data: raw}, nil
	}
	// The endings a person sees and a computer acts on. "invoice.pdf.exe" and
	// a name turned around with U+202E are both judged by the last one.
	ext := ending(safeName(name, "attachment", ""))
	if runs[ext] || macroEnding[ext] && what != "zip" && what != "ole" {
		return withhold("a ." + ext + " file runs as a program when it is opened")
	}
	// A PDF reader opens a file whose %PDF- mark is anywhere in its first
	// kilobyte, whatever comes before it. Such a file is two kinds at once.
	// Archives that are written again, and pictures that are drawn again,
	// lose the PDF; the others would pass it on as it came.
	if pdfMark(raw) && !rewritten[what] {
		return withhold("it is built to open both as a PDF and as another kind of file")
	}

	switch what {
	case "exe":
		return withhold("it is a program")
	case "png", "jpeg", "gif":
		data, err := picture(what, raw)
		if err != nil {
			return withhold("the picture is broken, or was built to break the app that shows it")
		}
		if data == nil && pdfMark(raw) {
			return withhold("it is built to open both as a PDF and as another kind of file")
		}
		if data == nil && room("image") {
			return nil, nil
		}
		if data == nil {
			c.rep.note(Unchecked, shown, "the picture is too large to redraw here")
			data = raw
		}
		return keep(map[string]string{"png": ".png", "jpeg": ".jpg", "gif": ".gif"}[what], "image/"+what, data)
	case "pdf":
		data, st, mailOnly := pdfMail(raw)
		var cut bool
		if data, cut = pdfEnd(data); isZip(data) {
			return withhold("it is built to open both as a PDF and as another kind of file")
		}
		if cut {
			c.rep.note(Cleaned, shown, "data after the end of the PDF, which PDF readers don't show, was left out")
		}
		if st == pdfLocked {
			// Nobody can look for scripts in its encrypted streams, so it
			// can't be cleaned. A locked PDF, such as a bank statement or a
			// payslip, is ordinary mail, and mail providers deliver it with
			// a warning rather than hold it, so it comes as it came with a
			// note that it was not checked.
			c.rep.note(Unchecked, shown, "the PDF has a password, so nobody could look inside it: open it only if you expected it from this sender")
			out := raw
			if trimmed, more := pdfEnd(raw); more {
				out = trimmed
			}
			return keep(".pdf", "application/pdf", out)
		}
		switch {
		case st == pdfBroken:
			if room("pdf") {
				return nil, nil
			}
			return withhold("the PDF hides automatic actions where they can't be switched off safely")
		case st == pdfCleaned && mailOnly:
			c.rep.Active++
			c.rep.note(Cleaned, shown, "mail links in the PDF, which would have written from your own address, were switched off")
		case st == pdfCleaned:
			c.rep.Active++
			c.rep.note(Cleaned, shown, "scripts and automatic actions in the PDF were switched off")
		}
		return keep(".pdf", "application/pdf", data)
	case "zip":
		return c.zip(name, shown, raw, depth, withhold)
	case "ole":
		return c.ole(name, shown, ext, raw, withhold, keep, room)
	case "gzip", "bzip2":
		return c.compressed(name, shown, what, raw, depth, withhold)
	case "tar":
		return c.tar(name, shown, raw, depth, withhold)
	case "archive":
		c.rep.note(Unchecked, shown, "this kind of archive can't be opened here, so check what is in it before you open a file from it")
		return keep("", "application/octet-stream", raw)
	case "rtf":
		if rtfObject.Match(raw) {
			if room("rtf") {
				return nil, nil
			}
			return withhold("the RTF file has another program's file built in")
		}
		what := map[string]bool{}
		data, ok := c.rtf(raw, what)
		if !ok {
			return withhold("the RTF file is broken, or was built to confuse the program that opens it")
		}
		if len(what) > 0 {
			c.rep.Active += len(what)
			c.rep.note(Cleaned, safeName(name, "document", ".rtf"), "removed from the document: "+list(what))
		}
		return keep(".rtf", "application/rtf", data)
	case "disk":
		return withhold("it is a disk image, which can hold programs that skip the usual warnings")
	}

	// WEBP, BMP and TIFF are drawn again as a PNG. One that can't be is
	// treated as before: the scan room, or passed on with a note.
	if k := otherKind(raw); what == "" && k != "" {
		if data, err := picture(k, raw); err == nil && data != nil {
			return keep(".png", "image/png", data)
		}
	}

	// Text of some kind, or a format without a reader here.
	text := toUTF8(raw, cs, false)
	xmlish := ext == "xml" || ext == "xsl" || ext == "xslt" || ext == "" && xmlType(mt)
	head := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(text[:min(len(text), 4096)], "\uFEFF")))
	isText := looksText(raw)
	switch {
	case isText && (ext == "ics" || mt == "text/calendar" || strings.HasPrefix(head, "begin:vcalendar")):
		if len(raw) > maxText {
			return tooLong()
		}
		s, active := c.calendar(c.text(text))
		if active > 0 {
			c.rep.Active += active
			c.rep.note(Cleaned, shown, "alarms, attachments and web content in the invitation were removed")
		}
		f, err := keep(".ics", "text/calendar", []byte(crlf(s)))
		f.charset = "utf-8"
		return f, err
	case isText && (ext == "vcf" || ext == "vcard" || mt == "text/vcard" || mt == "text/x-vcard" || mt == "text/directory" || strings.HasPrefix(head, "begin:vcard")):
		if len(raw) > maxText {
			return tooLong()
		}
		text = c.text(text)
		s, active := vcard(text)
		if active > 0 {
			c.rep.Active += active
			c.rep.note(Cleaned, shown, "pictures, sounds and other things the contact card loads from the internet were removed")
		} else {
			s = text
		}
		f, err := keep(".vcf", "text/vcard", []byte(s))
		f.charset = "utf-8"
		return f, err
	case ext == "svg" || isText && (mt == "image/svg+xml" || strings.Contains(head, "<svg")) && !strings.Contains(head, "<html"):
		if len(raw) > maxText {
			return tooLong()
		}
		s, active, err := svg(text)
		if err != nil {
			return withhold("the SVG picture is broken or hides code")
		}
		if active > 0 {
			c.rep.Active += active
			c.rep.note(Cleaned, shown, "code and outside links in the SVG picture were removed")
		}
		return keep(".svg", "image/svg+xml", []byte(s))
	case pageEnding[ext] || isText && (mt == "text/html" || mt == "application/xhtml+xml" || pageRe.MatchString(head)):
		// A name that opens as a page is rebuilt as one, whatever is in it.
		if len(raw) > maxText {
			return tooLong()
		}
		before := c.rep.Active
		s := c.html(text, shown)
		if c.rep.Active > before {
			c.rep.note(Cleaned, shown, "scripts and forms in the web page were removed")
		}
		return keep(".html", "text/html", []byte(s))
	case xmlish && isText && ext != "xsl" && ext != "xslt" && len(raw) <= maxText && plainXML(raw):
		return keep(".xml", "application/xml", raw) // data, such as an e-invoice
	case renders[ext] || xmlish:
		// It could open as a page, so it comes as plain text, unchanged.
		c.rep.note(Unchecked, shown, "it could open as a web page, so it comes as a plain file of the same content")
		if looksText(raw) {
			return keep(".txt", "text/plain", raw)
		}
		return keep(".bin", "application/octet-stream", raw)
	case isText && (ext == "csv" || ext == "tsv" || csvType(mt)):
		in := raw
		if len(raw) >= 2 && (raw[0] == 0xff && raw[1] == 0xfe || raw[0] == 0xfe && raw[1] == 0xff) {
			// Table programs write and read UTF-16 too. The copy is UTF-8
			// with a mark, which they read the same.
			in = []byte("\xef\xbb\xbf" + strings.TrimPrefix(toUTF8(raw, "utf-16", false), "\uFEFF"))
		}
		data, n := defuseCSV(in, ext == "tsv" || mt == "text/tab-separated-values")
		if n == 0 {
			data = raw
		}
		if n > 0 {
			c.rep.Active += n
			c.rep.note(Cleaned, shown, "cells that a table program would run as formulas were turned into plain text")
		}
		f, err := keep("", "text/csv", data)
		if ext == "tsv" || mt == "text/tab-separated-values" {
			f.mime = "text/tab-separated-values"
		}
		return f, err
	case isText && strings.HasPrefix(head, "#!"):
		return keep(".txt", "text/plain", []byte(text))
	case isText && strings.HasPrefix(mt, "text/") && utf8.ValidString(text):
		if xmlType(mt) {
			mt = "text/plain"
		}
		f, err := keep("", mt, []byte(text))
		f.charset = "utf-8"
		return f, err
	}
	if mt == "text/html" || mt == "image/svg+xml" || mt == "application/xhtml+xml" || strings.Contains(mt, "script") || xmlType(mt) {
		mt = "application/octet-stream" // says it is a page, but is not text
	}
	if !isText && otherPicture(raw) && room("image") {
		return nil, nil
	}
	if !isText && !plainMedia(mt) {
		c.rep.note(Unchecked, shown, "this kind of file can't be checked here")
	}
	return keep("", mt, raw)
}

// pdfEnd cuts a PDF after its last %%EOF and the line end after it. PDF
// readers stop there (ISO 32000-1, 7.5.5), but an archive program reads what
// comes after, such as a zip, whose directory is at the end of the file.
// cut reports that something more than white space or zero bytes went.
func pdfEnd(b []byte) ([]byte, bool) {
	i := bytes.LastIndex(b, []byte("%%EOF"))
	if i < 0 {
		return b, false
	}
	end := i + 5
	if end < len(b) && b[end] == '\r' {
		end++
	}
	if end < len(b) && b[end] == '\n' {
		end++
	}
	if end == len(b) {
		return b, false
	}
	rest := b[end:]
	return b[:end], len(bytes.Trim(rest, "\x00\t\n\f\r ")) > 0
}

// isZip reports a file that a zip program opens: one with an end of central
// directory record that leads to a directory it can read.
func isZip(b []byte) bool {
	if !bytes.Contains(b[max(0, len(b)-66000):], []byte("PK\x05\x06")) {
		return false
	}
	_, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	return err == nil
}

// trueEnding is the ending and type a file passed on unread gets when its
// name or type promised another kind of file.
func trueEnding(what string, data []byte) (string, string) {
	switch what {
	case "archive":
		return archiveEnding(data), "application/octet-stream"
	case "ole":
		if k := oleKind(data); k != "" {
			return "." + k, "application/octet-stream"
		}
		if oleName(data, "__properties_version1.0") {
			return ".msg", "application/vnd.ms-outlook"
		}
	case "":
		if looksText(data) {
			return ".txt", "text/plain"
		}
	}
	return ".bin", "application/octet-stream"
}

func csvType(mt string) bool {
	return mt == "text/csv" || mt == "application/csv" || mt == "text/comma-separated-values" || mt == "text/tab-separated-values"
}

// defuseCSV puts ' in front of every cell that a table program would run
// as a formula: one that starts with =, +, -, @, a tab or a carriage return
// (OWASP, CSV Injection). A number with a sign stays as it is. Quoting and
// every other byte stay as they were, so the table looks the same. The
// separator may be a comma or a semicolon, as table programs set it by
// country, or a tab.
func defuseCSV(b []byte, tabs bool) ([]byte, int) {
	sep := func(c byte) bool { return c == ',' || c == ';' }
	if tabs {
		sep = func(c byte) bool { return c == '\t' }
	}
	// formula reports a cell at b[i] that would run as one.
	formula := func(i int) bool {
		switch b[i] {
		case '=', '@':
			return true
		case '\t':
			return !tabs
		case '\r':
			return i+1 < len(b) && b[i+1] != '\n'
		case '+', '-':
			j := i + 1
			for j < len(b) && !sep(b[j]) && b[j] != '\r' && b[j] != '\n' && b[j] != '"' {
				j++
			}
			return !number(string(b[i:j]))
		}
		return false
	}
	var out bytes.Buffer
	n, start, quoted := 0, true, false
	i := 0
	if bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) {
		out.WriteString("\xef\xbb\xbf")
		i = 3
	}
	for ; i < len(b); i++ {
		c := b[i]
		if quoted {
			out.WriteByte(c)
			if c == '"' {
				if i+1 < len(b) && b[i+1] == '"' {
					out.WriteByte('"')
					i++
					continue
				}
				quoted = false
			}
			continue
		}
		if start {
			start = false
			if c == '"' {
				out.WriteByte(c)
				quoted = true
				if i+1 < len(b) && formula(i+1) {
					out.WriteByte('\'')
					n++
				}
				continue
			}
			if formula(i) {
				out.WriteByte('\'')
				n++
			}
		}
		out.WriteByte(c)
		if sep(c) || c == '\n' || c == '\r' {
			start = true
		}
	}
	if n == 0 {
		return b, 0
	}
	return out.Bytes(), n
}

// number reports a plain number with a sign, such as -12.50, +3, -1,234.00,
// -$12.50 or -1.5e3, which a table program reads as a number, not a
// formula, and a cell of nothing but dashes, which stands for none.
func number(s string) bool {
	if strings.Trim(s, "-+ ") == "" {
		return true
	}
	t := strings.NewReplacer(",", "", "%", "", "$", "", "€", "", "£", "", "¥", "").Replace(s)
	if !strings.ContainsAny(t, "0123456789") || strings.ContainsFunc(t, func(r rune) bool { return !strings.ContainsRune("0123456789.eE+-", r) }) {
		return false
	}
	_, err := strconv.ParseFloat(t, 64)
	return err == nil
}

// rewritten are the kinds of file that are written again from what was
// read, so nothing else in their bytes reaches the reader.
var rewritten = map[string]bool{"pdf": true, "zip": true, "exe": true, "png": true, "jpeg": true, "gif": true, "tar": true, "gzip": true, "bzip2": true}

// maxDocs is how many documents of one mail go to the scan room.
const maxDocs = 5

// oleKind names an old Office document by the stream that holds its content.
// A document with a password is not one the room can open.
func oleKind(b []byte) string {
	switch {
	case oleName(b, "EncryptedPackage"):
		return ""
	case oleName(b, "WordDocument"):
		return "doc"
	case oleName(b, "Workbook") || oleName(b, "Book"):
		return "xls"
	case oleName(b, "PowerPoint Document"):
		return "ppt"
	}
	return ""
}

// otherPicture knows the picture kinds that are not redrawn here.
func otherPicture(b []byte) bool {
	return bytes.HasPrefix(b, []byte("II*\x00")) || bytes.HasPrefix(b, []byte("MM\x00*")) || bytes.HasPrefix(b, []byte("BM")) && len(b) > 54 ||
		len(b) > 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP"
}

// renders are endings a browser or mail app opens as a page, which can run
// scripts. pageEnding are those rebuilt as HTML.
var (
	renders    = set("htm html shtml shtm xhtml xht xml xsl xslt svg svgz mht mhtml")
	pageEnding = set("htm html shtml shtm xhtml xht")
)

// xmlType reports a content type a browser shows as XML, which can be a page.
func xmlType(mt string) bool {
	return mt == "text/xml" || mt == "application/xml" || mt == "text/xsl" || strings.HasSuffix(mt, "+xml")
}

// pageSpaces are the XML namespaces a browser runs or shows as a page.
var pageSpaces = map[string]bool{
	"http://www.w3.org/1999/xhtml": true, "http://www.w3.org/2000/svg": true, "http://www.w3.org/1998/math/mathml": true,
	"http://www.w3.org/1999/xsl/transform": true, "http://www.w3.org/1999/xlink": true, "http://www.w3.org/2001/xinclude": true,
	"http://www.w3.org/2003/xinclude": true, "http://www.w3.org/2002/xforms": true,
}

// plainXML reports XML that is only data: well formed, no document type, no
// style sheet, and nothing in a namespace that a browser runs or shows as a
// page. The parser reads it, so a namespace written with character
// references is seen as what it is.
func plainXML(b []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = charset.NewReaderLabel
	page := func(ns string) bool { return pageSpaces[strings.ToLower(strings.TrimSpace(ns))] }
	for {
		t, err := d.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		switch t := t.(type) {
		case xml.StartElement:
			if page(t.Name.Space) {
				return false
			}
			for _, a := range t.Attr {
				if page(a.Name.Space) || (a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns") && page(a.Value) {
					return false
				}
			}
		case xml.ProcInst:
			if !strings.EqualFold(t.Target, "xml") {
				return false // xml-stylesheet and anything else that asks for something
			}
		case xml.Directive:
			return false // a document type, which can define entities
		}
	}
}

var (
	pageRe    = regexp.MustCompile(`<!doctype html|<html|<script|<iframe|<body|<meta http-equiv`)
	rtfObject = regexp.MustCompile(`(?i)\\(obj(ect|data|embed|link|autlink|ocx|update|class)|\*\\generator\s*riched20.{0,40}\\objdata|template)`)
)

func plainMedia(mt string) bool {
	return strings.HasPrefix(mt, "audio/") || strings.HasPrefix(mt, "video/")
}

var magics = []struct{ m, what string }{
	{"\x89PNG\r\n\x1a\n", "png"}, {"\xff\xd8\xff", "jpeg"}, {"GIF87a", "gif"}, {"GIF89a", "gif"},
	{"PK\x03\x04", "zip"}, {"PK\x05\x06", "zip"}, {"PK\x07\x08", "zip"},
	{"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"}, {"{\\rt", "rtf"},
	{"MZ", "exe"}, {"\x7fELF", "exe"}, {"\xfe\xed\xfa\xce", "exe"}, {"\xfe\xed\xfa\xcf", "exe"}, {"\xce\xfa\xed\xfe", "exe"}, {"\xcf\xfa\xed\xfe", "exe"},
	{"\xca\xfe\xba\xbe", "exe"}, {"L\x00\x00\x00\x01\x14\x02\x00", "exe"}, {"dex\n", "exe"}, {"\x00asm", "exe"}, {"ITSF", "exe"},
	{"Rar!\x1a\x07", "archive"}, {"7z\xbc\xaf\x27\x1c", "archive"}, {"\x1f\x8b\x08", "gzip"}, {"\xfd7zXZ\x00", "archive"},
	{"\x28\xb5\x2f\xfd", "archive"}, {"\x60\xea", "archive"}, {"MSCF", "disk"}, {"vhdxfile", "disk"}, {"conectix", "disk"}, {"KDMV", "disk"},
}

// sniff tells what a file is by its content. The name and the type in the
// mail are the sender's word and decide nothing here.
func sniff(b []byte) string {
	for _, m := range magics {
		if len(b) >= len(m.m) && string(b[:len(m.m)]) == m.m {
			if m.what == "exe" && m.m == "MZ" && !program(b) {
				continue
			}
			return m.what
		}
	}
	// "BZh", the block size and the mark of a block or of the end.
	if len(b) >= 10 && string(b[:3]) == "BZh" && b[3] >= '1' && b[3] <= '9' && (string(b[4:10]) == "1AY&SY" || string(b[4:10]) == "\x17rE8P\x90") {
		return "bzip2"
	}
	// A tar whose first file is a PDF has the PDF's mark in its first
	// kilobyte too. It is read as the tar it is, and written again.
	if len(b) > 262 && string(b[257:262]) == "ustar" || tarHeader(b) {
		return "tar"
	}
	// Readers accept a PDF whose mark starts anywhere in the first kilobyte.
	if bytes.Contains(b[:min(len(b), 1024)], []byte("%PDF-")) {
		return "pdf"
	}
	if len(b) > 0x8006 && string(b[0x8001:0x8006]) == "CD001" {
		return "disk"
	}
	// A zip with something in front of it still opens as a zip.
	if !looksText(b) && bytes.Contains(b[max(0, len(b)-66000):], []byte("PK\x05\x06")) {
		if _, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
			return "zip"
		}
	}
	return ""
}

// tarHeader reports the header of an old tar archive, which has no ustar
// mark but a checksum that tar programs check (POSIX.1-1988, the "chksum"
// field: the sum of the header's bytes with the field read as spaces).
func tarHeader(b []byte) bool {
	if len(b) < 512 || b[0] == 0 {
		return false
	}
	want, n := int64(0), 0
	for _, c := range b[148:156] {
		switch {
		case c >= '0' && c <= '7':
			want = want*8 + int64(c-'0')
			n++
		case c == 0 || c == ' ':
		default:
			return false
		}
	}
	if n == 0 {
		return false
	}
	var sum, signed int64
	for i, c := range b[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int64(c)
		signed += int64(int8(c))
	}
	return want == sum || want == signed
}

// program tells a Windows program from text that starts with MZ.
func program(b []byte) bool { return len(b) < 64 || !looksText(b[:64]) }

func looksText(b []byte) bool {
	b = b[:min(len(b), 8192)]
	if len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
		return true // UTF-16 with a byte order mark
	}
	bad := 0
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != 0x0c && c != 0x1b {
			bad++
		}
	}
	return bad*50 <= len(b)
}

// ole judges an old Office file (.doc, .xls, .ppt, .msg) by the names of the
// streams inside it. Those that carry macros or a built-in object are taken
// out, the rest is passed on.
func (c *cleaner) ole(name, shown, ext string, raw []byte, withhold func(string) (*file, error), keep func(string, string, []byte) (*file, error), room func(string) bool) (*file, error) {
	if ext == "" || ext == "msi" || oleName(raw, "_StringData") {
		return withhold("it is a program or an unknown kind of Office file")
	}
	kind := oleKind(raw)
	// The streams of a workbook and the storages of an Outlook item are read
	// for what their names can't show. One that can't be read is not judged
	// by them.
	cf, err := readCFB(raw)
	var wb struct{ macros, locked bool }
	msg := false
	if err == nil {
		if kind == "xls" {
			w := cf.stream("Workbook")
			if w == nil {
				w = cf.stream("Book")
			}
			wb.macros, wb.locked = xlm(w)
		}
		msg = kind == "" && cf.storage("__") || oleName(raw, "__properties_version1.0")
	} else if kind == "xls" || oleName(raw, "__properties_version1.0") {
		return withhold("the file is broken, or was built to confuse the program that opens it")
	}
	switch {
	case oleName(raw, "_VBA_PROJECT") || oleName(raw, "VBA") || oleName(raw, "Macros"):
		if kind != "" && room(kind) {
			return nil, nil
		}
		return withhold("the document has macros, which are small programs")
	case oleName(raw, "Equation Native") || oleName(raw, "\x01Ole10Native") || oleName(raw, "Package") || oleName(raw, "ObjectPool"):
		if kind != "" && room(kind) {
			return nil, nil
		}
		return withhold("the document has another program's file built in")
	case kind == "xls" && wb.macros:
		if room(kind) {
			return nil, nil
		}
		return withhold("the workbook has old Excel 4 macros, which are small programs")
	case kind == "xls" && wb.locked:
		return withhold("the workbook has a password, so nobody could look for macros in it")
	case msg && cf.storage("__attach_version1.0_#"):
		return withhold("the Outlook item holds files, which can't be checked inside it")
	case msg:
		c.rep.note(Unchecked, shown, "an Outlook item can only be checked for files inside it")
	case oleName(raw, "EncryptedPackage"):
		c.rep.note(Unchecked, shown, "the document has a password, so nobody could look inside")
	case kind != "" && c.opt.Room && len(raw) <= 25<<20 && len(c.rep.Room) < maxDocs:
		// The original comes too, and a picture copy follows as extra help.
		c.rep.Room = append(c.rep.Room, Doc{shown, kind, raw})
		c.rep.note(Unchecked, shown, "old Office files can only be checked for macros. A picture copy of its pages follows in a few minutes")
	default:
		c.rep.note(Unchecked, shown, "old Office files can only be checked for macros")
	}
	return keep("", "application/octet-stream", raw)
}

// oleName looks for a directory entry: the name in UTF-16, at the start of a
// 128 byte record, with its length in bytes at offset 64 (MS-CFB 2.6.1).
// Names are compared without case, as MS-CFB 2.6.4 does.
func oleName(b []byte, name string) bool {
	l := 2*len(name) + 2
	for i := 0; i+128 <= len(b); i += 128 {
		if int(b[i+64])|int(b[i+65])<<8 != l || b[i+l-2] != 0 || b[i+l-1] != 0 {
			continue
		}
		same := true
		for k := 0; k < len(name) && same; k++ {
			same = b[i+2*k+1] == 0 && lower(b[i+2*k]) == lower(name[k])
		}
		if same {
			return true
		}
	}
	return false
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
