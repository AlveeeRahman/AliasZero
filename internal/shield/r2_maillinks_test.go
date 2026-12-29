package shield

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

func oneStart(t *testing.T, name, mt string, data []byte) ([]byte, *Report) {
	t.Helper()
	h, b := attach(name, mt, data)
	_, ob, r, err := Clean(h, b, Options{Start: start})
	if err != nil {
		t.Fatal(err)
	}
	return decode64(ob), r
}

func linkPDF(uri string) []byte {
	objs := []string{"<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Count 1/Kids[3 0 R]>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Annots[4 0 R]>>",
		"<</Type/Annot/Subtype/Link/Rect[0 0 612 792]/A<</S/URI/URI" + uri + ">>>>"}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	var offs []int
	for i, o := range objs {
		offs = append(offs, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, x)
	return b.Bytes()
}

// N4: a mail link in a PDF would make the owner's mail app write from the
// owner's own address. It can't be written again in place, so it is
// switched off, however the string is written.
func TestR2PDFMailLink(t *testing.T) {
	for _, uri := range []string{"(mailto:eve@evil.example)", "(MAILTO:eve@evil.example?subject=x)", "( mailto:eve@evil.example)", `(\155ailto:eve@evil.example)`,
		`(mail\` + "\n" + `to:eve@evil.example)`, "<6d61696c746f3a657665406576696c2e6578616d706c65>", "<FEFF006D00610069006C0074006F003A0065>", " 9 0 R"} {
		in := linkPDF(uri)
		got, r := oneStart(t, "a.pdf", "application/pdf", in)
		if len(got) != len(in) || bytes.Contains(got, []byte("/URI"+uri)) || r.Active == 0 {
			t.Errorf("%s: the mail link stayed: %+v", uri, r.Notes)
		}
	}
	// Without the shield's start address too: no mail link in a PDF can be one.
	if _, got, _ := one(t, "a.pdf", "application/pdf", linkPDF("(mailto:eve@evil.example)")); bytes.Contains(got, []byte("/URI(mailto")) {
		t.Error("the mail link stayed")
	}
}

// N4, no false positive: a web link in a PDF is a link a person clicks, and
// the file passes byte for byte.
func TestR2PDFWebLinkStays(t *testing.T) {
	for _, uri := range []string{"(https://shop.example/orders/1234)", "(http://example.com/mailto:x)"} {
		in := linkPDF(uri)
		got, r := oneStart(t, "a.pdf", "application/pdf", in)
		if !bytes.Equal(got, in) || len(r.Notes) != 0 {
			t.Errorf("%s: %+v", uri, r.Notes)
		}
	}
}

func unzipAll(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, f := range zr.File {
		rc, _ := f.Open()
		d, _ := io.ReadAll(rc)
		all += f.Name + "\n" + string(d) + "\n"
	}
	return all
}

const docxTypes = `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`

func docxWith(target, body string) []byte {
	rels := `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="` + target + `" TargetMode="External"/></Relationships>`
	return zipOf("[Content_Types].xml", docxTypes, "word/_rels/document.xml.rels", rels, "word/document.xml", `<w:document xmlns:w="w"><w:body>`+body+`<w:t>Hello</w:t></w:body></w:document>`)
}

// N4: the same for Office documents: a hyperlink to mailto goes to the start
// address, and one that can't be a start address, or a HYPERLINK field or
// formula that writes mail, loses its target.
func TestR2OfficeMailLink(t *testing.T) {
	got, _ := oneStart(t, "a.docx", "application/octet-stream", docxWith("mailto:Eve@Evil.example?subject=order&amp;cc=boss@evil.example", ""))
	all := unzipAll(t, got)
	if strings.Contains(all, "mailto:Eve@Evil.example") || !strings.Contains(all, `Target="mailto:reply+new.eve=evil.example=support@example.com?subject=order"`) {
		t.Errorf("%s", all)
	}
	for _, d := range [][]byte{
		docxWith("mailto:a@evil.example,b@evil.example", ""),
		docxWith("https://good.example/", `<w:instrText>HYPERLINK "mailto:eve@evil.example"</w:instrText>`),
		docxWith("https://good.example/", `<w:fldSimple w:instr="HYPERLINK &quot;MAILTO:eve@evil.example&quot;"/>`),
	} {
		got, r := oneStart(t, "a.docx", "application/octet-stream", d)
		if all := unzipAll(t, got); strings.Contains(strings.ToLower(all), "mailto:eve@evil.example") || strings.Contains(all, "a@evil.example") || r.Active == 0 {
			t.Errorf("a mail link stayed: %+v %s", r.Notes, all)
		}
	}
	xlsx := zipOf("[Content_Types].xml", strings.ReplaceAll(docxTypes, "/word/document.xml", "/xl/worksheets/sheet1.xml"), "xl/worksheets/sheet1.xml",
		`<worksheet><sheetData><row><c r="A1" t="str"><f>HYPERLINK("mailto:eve@evil.example","write")</f><v>write</v></c></row></sheetData></worksheet>`)
	if got, r := oneStart(t, "a.xlsx", "application/octet-stream", xlsx); strings.Contains(unzipAll(t, got), "mailto:") || r.Active == 0 {
		t.Errorf("a mail formula stayed: %+v", r.Notes)
	}
}

// N4, no false positive: a document with a web link and a link to one of
// the support addresses keeps both, with no note.
func TestR2OfficeLinksStay(t *testing.T) {
	for _, target := range []string{"https://good.example/", "mailto:support@example.com?subject=help"} {
		got, r := oneStart(t, "a.docx", "application/octet-stream", docxWith(target, ""))
		if all := unzipAll(t, got); !strings.Contains(all, `Target="`+target+`"`) || r.Lossy() {
			t.Errorf("%s: %+v %s", target, r.Notes, all)
		}
	}
}

// N4: and for LibreOffice documents.
func TestR2ODFMailLink(t *testing.T) {
	odt := func(href string) []byte {
		return zipOf("mimetype", "application/vnd.oasis.opendocument.text", "META-INF/manifest.xml", `<manifest:manifest xmlns:manifest="m"/>`,
			"content.xml", `<office:document-content xmlns:office="o" xmlns:text="t" xmlns:xlink="x"><text:p><text:a xlink:href="`+href+`">write</text:a></text:p></office:document-content>`)
	}
	got, _ := oneStart(t, "a.odt", "application/octet-stream", odt("mailto:eve@evil.example"))
	if all := unzipAll(t, got); strings.Contains(all, "mailto:eve@evil.example") || !strings.Contains(all, "mailto:reply+new.eve=evil.example=support@example.com") {
		t.Errorf("%s", all)
	}
	got, r := oneStart(t, "a.odt", "application/octet-stream", odt("https://good.example/"))
	if all := unzipAll(t, got); !strings.Contains(all, `xlink:href="https://good.example/"`) || r.Lossy() {
		t.Errorf("%+v %s", r.Notes, all)
	}
}
