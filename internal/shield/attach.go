package shield

import (
	"archive/zip"
	"bytes"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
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
		slk sh so sys terminal theme themepack tmp udl url vb vbe vbp vbs vhd vhdx vsmacros vsw vxd webloc website wsb wsc wsf wsh xbap xll xnk xps`) {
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
		n := safeName(name, "attachment", ext)
		return &file{name: n, mime: mt, data: data}, nil
	}
	// The endings a person sees and a computer acts on. "invoice.pdf.exe" and
	// a name turned around with U+202E are both judged by the last one.
	ext := ending(safeName(name, "attachment", ""))
	if runs[ext] || macroEnding[ext] && what != "zip" && what != "ole" {
		return withhold("a ." + ext + " file runs as a program when it is opened")
	}

	switch what {
	case "exe":
		return withhold("it is a program")
	case "png", "jpeg", "gif":
		data, err := picture(what, raw)
		if err != nil {
			return withhold("the picture is broken, or was built to break the app that shows it")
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
		data, st := pdf(raw)
		switch st {
		case pdfBroken:
			if room("pdf") {
				return nil, nil
			}
			return withhold("the PDF hides automatic actions where they can't be switched off safely")
		case pdfCleaned:
			c.rep.Active++
			c.rep.note(Cleaned, shown, "scripts and automatic actions in the PDF were switched off")
		case pdfLocked:
			c.rep.note(Unchecked, shown, "the PDF is locked, so it could only be checked in part")
		}
		return keep(".pdf", "application/pdf", data)
	case "zip":
		return c.zip(name, shown, raw, depth, withhold)
	case "ole":
		if kind := oleKind(raw); kind != "" && room(kind) {
			return nil, nil
		}
		return c.ole(name, shown, ext, raw, withhold, keep)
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
		return keep(".rtf", "application/rtf", raw)
	case "disk":
		return withhold("it is a disk image, which can hold programs that skip the usual warnings")
	}

	// Text of some kind, or a format without a reader here.
	text := toUTF8(raw, cs, false)
	head := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(text[:min(len(text), 4096)], "\uFEFF")))
	isText := looksText(raw)
	switch {
	case isText && (ext == "ics" || mt == "text/calendar" || strings.HasPrefix(head, "begin:vcalendar")):
		s, active := calendar(c.text(text))
		if active > 0 {
			c.rep.Active += active
			c.rep.note(Cleaned, shown, "alarms, attachments and web content in the invitation were removed")
		}
		f, err := keep(".ics", "text/calendar", []byte(crlf(s)))
		f.charset = "utf-8"
		return f, err
	case isText && (ext == "svg" || mt == "image/svg+xml" || strings.Contains(head, "<svg")) && !strings.Contains(head, "<html"):
		s, active, err := svg(text)
		if err != nil {
			return withhold("the SVG picture is broken or hides code")
		}
		if active > 0 {
			c.rep.Active += active
			c.rep.note(Cleaned, shown, "code and outside links in the SVG picture were removed")
		}
		return keep(".svg", "image/svg+xml", []byte(s))
	case isText && (ext == "htm" || ext == "html" || ext == "shtml" || ext == "xhtml" || ext == "xht" || mt == "text/html" || mt == "application/xhtml+xml" || pageRe.MatchString(head)):
		before := c.rep.Active
		s := c.html(text, shown)
		if c.rep.Active > before {
			c.rep.note(Cleaned, shown, "scripts and forms in the web page were removed")
		}
		return keep(".html", "text/html", []byte(s))
	case isText && strings.HasPrefix(head, "#!"):
		return keep(".txt", "text/plain", []byte(text))
	case isText && strings.HasPrefix(mt, "text/") && utf8.ValidString(text):
		f, err := keep("", mt, []byte(text))
		f.charset = "utf-8"
		return f, err
	}
	if mt == "text/html" || mt == "image/svg+xml" || mt == "application/xhtml+xml" || strings.Contains(mt, "script") {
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

var (
	pageRe    = regexp.MustCompile(`<!doctype html|<html|<script|<iframe|<body|<meta http-equiv`)
	rtfObject = regexp.MustCompile(`(?i)\\(obj(ect|data|embed|link|autlink|ocx|update|class)|\*\\generator\s*riched20.{0,40}\\objdata|template|field.{0,60}dde)`)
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
	{"Rar!\x1a\x07", "archive"}, {"7z\xbc\xaf\x27\x1c", "archive"}, {"\x1f\x8b", "archive"}, {"BZh", "archive"}, {"\xfd7zXZ\x00", "archive"},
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
	// Readers accept a PDF whose mark starts anywhere in the first kilobyte.
	if bytes.Contains(b[:min(len(b), 1024)], []byte("%PDF-")) {
		return "pdf"
	}
	if len(b) > 0x8006 && string(b[0x8001:0x8006]) == "CD001" {
		return "disk"
	}
	if len(b) > 262 && string(b[257:262]) == "ustar" {
		return "archive"
	}
	// A zip with something in front of it still opens as a zip.
	if !looksText(b) && bytes.Contains(b[max(0, len(b)-66000):], []byte("PK\x05\x06")) {
		if _, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
			return "zip"
		}
	}
	return ""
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
func (c *cleaner) ole(name, shown, ext string, raw []byte, withhold func(string) (*file, error), keep func(string, string, []byte) (*file, error)) (*file, error) {
	if ext == "" || ext == "msi" || oleName(raw, "_StringData") {
		return withhold("it is a program or an unknown kind of Office file")
	}
	switch {
	case oleName(raw, "_VBA_PROJECT") || oleName(raw, "VBA") || oleName(raw, "Macros"):
		return withhold("the document has macros, which are small programs")
	case oleName(raw, "Equation Native") || oleName(raw, "\x01Ole10Native") || oleName(raw, "Package"):
		return withhold("the document has another program's file built in")
	case oleName(raw, "EncryptedPackage"):
		c.rep.note(Unchecked, shown, "the document has a password, so nobody could look inside")
	default:
		c.rep.note(Unchecked, shown, "old Office files can only be checked for macros")
	}
	return keep("", "application/octet-stream", raw)
}

// oleName looks for a directory entry: the name in UTF-16, at the start of a
// 128 byte record, with its length in bytes at offset 64 (MS-CFB 2.6.1).
func oleName(b []byte, name string) bool {
	u := make([]byte, 0, 2*len(name)+2)
	for i := 0; i < len(name); i++ {
		u = append(u, name[i], 0)
	}
	u = append(u, 0, 0)
	for off := 0; ; {
		i := bytes.Index(b[off:], u)
		if i < 0 {
			return false
		}
		i += off
		if i%128 == 0 && i+66 <= len(b) && int(b[i+64])|int(b[i+65])<<8 == len(u) {
			return true
		}
		off = i + 2
	}
}
