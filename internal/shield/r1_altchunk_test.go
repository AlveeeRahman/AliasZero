package shield

import (
	"strings"
	"testing"
)

const afRels = `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk" Target="TARGET"/></Relationships>`

const afDoc = `<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p><w:altChunk r:id="rId9"/></w:body></w:document>`

// F10: a part that Word imports and shows, such as the HTML, MHT or RTF of
// an altChunk, is cleaned like an attachment of its kind.
func TestR1AltChunk(t *testing.T) {
	for name, tc := range map[string]struct{ target, ct, data string }{
		"html": {"afchunk.htm", `<Override PartName="/word/afchunk.htm" ContentType="text/html"/>`,
			"<html><body><p>Imported</p><img src='http://track.example/a.gif'><script>alert(1)</script><link rel=stylesheet href='http://track.example/a.css'></body></html>"},
		"mht": {"afchunk.mht", `<Default Extension="mht" ContentType="message/rfc822"/>`,
			"MIME-Version: 1.0\r\nContent-Type: text/html\r\nContent-Location: file:///C:/x.htm\r\n\r\n<html><body><p>Imported</p><img src='http://track.example/m.gif'><script>alert(2)</script></body></html>"},
		"rtf":     {"afchunk.rtf", `<Default Extension="rtf" ContentType="application/rtf"/>`, `{\rtf1\ansi Imported{\object\objemb\objdata 0105 track.example}}`},
		"oddname": {"chunk.dat", `<Override PartName="/word/chunk.dat" ContentType="application/xhtml+xml"/>`, `<html xmlns="http://www.w3.org/1999/xhtml"><body><p>Imported</p><script>alert(3)</script><img src="http://track.example/x.gif"/></body></html>`},
	} {
		out, r := docxOut(t, "[Content_Types].xml", strings.Replace(ct2, "</Types>", tc.ct+"</Types>", 1), "word/document.xml", afDoc,
			"word/_rels/document.xml.rels", strings.Replace(afRels, "TARGET", tc.target, 1), "word/"+tc.target, tc.data)
		part := out["word/"+tc.target]
		if strings.Contains(part, "track.example") || strings.Contains(part, "<script") || strings.Contains(part, "objdata") || !r.Lossy() {
			t.Errorf("%s: %q %+v", name, part, r.Notes)
		}
		if name != "rtf" && !strings.Contains(part, "Imported") {
			t.Errorf("%s: the words were lost: %q", name, part)
		}
		if !strings.Contains(out["word/document.xml"], "altChunk") || !strings.Contains(out["word/_rels/document.xml.rels"], tc.target) {
			t.Errorf("%s: the document no longer opens: %v", name, out)
		}
	}
}

// An ordinary document with a harmless altChunk keeps its words and gets
// no note.
func TestR1OrdinaryAltChunk(t *testing.T) {
	out, r := docxOut(t, "[Content_Types].xml", strings.Replace(ct2, "</Types>", `<Default Extension="txt" ContentType="text/plain"/></Types>`, 1), "word/document.xml", afDoc,
		"word/_rels/document.xml.rels", strings.Replace(afRels, "TARGET", "chunk.txt", 1), "word/chunk.txt", "Plain words")
	if out["word/chunk.txt"] != "Plain words" || len(r.Notes) != 0 {
		t.Errorf("%v %+v", out, r.Notes)
	}
}
