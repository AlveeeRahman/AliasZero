package shield

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// G7: a URL reader strips control characters and spaces at both ends and
// tabs and line breaks anywhere (WHATWG URL, basic URL parser), so these
// are mail links too, in a PDF, a page and a document.
func TestR3MailLinksWithControls(t *testing.T) {
	for _, uri := range []string{`(\001mailto:eve@evil.example)`, `(\013mailto:eve@evil.example)`, "(mai\tlto:eve@evil.example)", `(ma\nilto:eve@evil.example)`,
		"(\x01mailto:eve@evil.example)", "(mailto:eve@evil.example\x1f)"} {
		in := linkPDF(uri)
		got, r := oneStart(t, "a.pdf", "application/pdf", in)
		if bytes.Contains(got, []byte("/URI"+uri)) || r.Active == 0 {
			t.Errorf("%q: the mail link stayed: %+v", uri, r.Notes)
		}
	}
	for _, href := range []string{"\x01mailto:eve@evil.example", "mai&#9;lto:eve@evil.example", "&#10;mailto:eve@evil.example"} {
		got, _, err := cleanStart(t, "From: a@example.com\nContent-Type: text/html\n\n<p><a href=\""+href+"\">write</a></p>")
		if err != nil || strings.Contains(got, "eve@evil.example") {
			t.Errorf("%q: %v %s", href, err, got)
		}
	}
	for _, target := range []string{"ma&#9;ilto:eve@evil.example", "&#10;mailto:eve@evil.example", " mailto:eve@evil.example"} {
		got, _ := oneStart(t, "a.docx", "application/octet-stream", docxWith(target, ""))
		if all := unzipAll(t, got); !strings.Contains(all, `Target="mailto:reply+new.eve=evil.example=support@example.com"`) {
			t.Errorf("%q: %s", target, all)
		}
	}
	odt := odtWith(`xmlns:xlink="http://www.w3.org/1999/xlink"`, `xlink:href="mai&#9;lto:eve@evil.example"`)
	if got, _ := oneStart(t, "a.odt", "application/octet-stream", odt); !strings.Contains(unzipAll(t, got), "mailto:reply+new.eve=evil.example=support@example.com") {
		t.Errorf("%s", unzipAll(t, got))
	}
}

func workbook(defined, sheet string) []byte {
	types := `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>`
	return zipOf("[Content_Types].xml", types,
		"xl/workbook.xml", `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1"/></sheets><definedNames>`+defined+`</definedNames></workbook>`,
		"xl/worksheets/sheet1.xml", `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><f>paylink</f><v>0</v></c></row></sheetData>`+sheet+`</worksheet>`)
}

// G8: formulas also sit in defined names, data validation, conditional
// formatting and charts, and are checked there as in cells.
func TestR3FormulasOutsideCells(t *testing.T) {
	for name, wb := range map[string][]byte{
		"defined mailto":     workbook(`<definedName name="paylink">HYPERLINK("mailto:eve@evil.example?subject=x","Pay here")</definedName>`, ""),
		"defined webservice": workbook(`<definedName name="ping">WEBSERVICE("http://track.evil.example/p")</definedName>`, ""),
		"defined filterxml":  workbook(`<definedName name="ping">FILTERXML(WEBSERVICE("http://track.evil.example/p"),"//a")</definedName>`, ""),
		"validation":         workbook("", `<dataValidations count="1"><dataValidation type="list" sqref="B1"><formula1>WEBSERVICE("http://track.evil.example/v")</formula1></dataValidation></dataValidations>`),
		"conditional":        workbook("", `<conditionalFormatting sqref="A1"><cfRule type="expression" priority="1"><formula>LEN(WEBSERVICE("http://track.evil.example/c"))&gt;0</formula></cfRule></conditionalFormatting>`),
	} {
		got, r := oneStart(t, "a.xlsx", "application/octet-stream", wb)
		all := unzipAll(t, got)
		if strings.Contains(all, "evil.example") || r.Active == 0 {
			t.Errorf("%s: %+v\n%s", name, r.Notes, all)
		}
		for _, n := range r.Notes {
			if strings.HasSuffix(n.Why, ": ") {
				t.Errorf("%s: a note with an empty list: %q", name, n.Why)
			}
		}
	}
}

// G8, no false positive: a print area and an ordinary named range stay,
// with no note.
func TestR3OrdinaryDefinedNamesStay(t *testing.T) {
	wb := workbook(`<definedName name="_xlnm.Print_Area" localSheetId="0">Sheet1!$A$1:$D$20</definedName><definedName name="paylink">SUM(Sheet1!$B$1:$B$9)</definedName>`,
		`<dataValidations count="1"><dataValidation type="list" sqref="B1"><formula1>"yes,no"</formula1></dataValidation></dataValidations>`)
	got, r := oneStart(t, "a.xlsx", "application/octet-stream", wb)
	all := unzipAll(t, got)
	if r.Lossy() || !strings.Contains(all, "Sheet1!$A$1:$D$20") || !strings.Contains(all, "SUM(Sheet1!$B$1:$B$9)") || !strings.Contains(all, `"yes,no"`) {
		t.Errorf("%+v\n%s", r.Notes, all)
	}
}

// G12: a note never ends in an empty list.
func TestR3NoteNamesWhatWasRemoved(t *testing.T) {
	xlsx := zipOf("[Content_Types].xml", strings.ReplaceAll(docxTypes, "/word/document.xml", "/xl/worksheets/sheet1.xml"), "xl/worksheets/sheet1.xml",
		`<worksheet><sheetData><row><c r="A1" t="str"><f>HYPERLINK("mailto:eve@evil.example","write")</f><v>write</v></c></row></sheetData></worksheet>`)
	_, r := oneStart(t, "a.xlsx", "application/octet-stream", xlsx)
	if len(r.Notes) != 1 || !strings.HasSuffix(r.Notes[0].Why, "mail links that would write from your own address") {
		t.Errorf("%+v", r.Notes)
	}
}

func odtWith(ns, link string) []byte {
	return odfZip("content.xml", `<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" `+ns+
		` office:version="1.3"><office:body><office:text><text:p><text:a `+link+`>write</text:a></text:p></office:text></office:body></office:document-content>`)
}

// odfZip is an OpenDocument text with the given members, mimetype first.
func odfZip(files ...string) []byte {
	all := append([]string{"mimetype", "application/vnd.oasis.opendocument.text",
		"META-INF/manifest.xml", `<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>`}, files...)
	return zipOf(all...)
}

// G9: a namespace is named by its URI. Any prefix may stand for it, or none
// for elements, so links and scripts are found by the URI.
func TestR3ODFOtherPrefixes(t *testing.T) {
	for name, odt := range map[string][]byte{
		"xl mailto": odtWith(`xmlns:xl="http://www.w3.org/1999/xlink"`, `xl:href="mailto:eve@evil.example?subject=x"`),
		"xl file":   odtWith(`xmlns:xl="http://www.w3.org/1999/xlink"`, `xl:href="file:///etc/passwd"`),
		"redefined": odtWith(`xmlns:xlink="urn:other" xmlns:q="http://www.w3.org/1999/xlink"`, `q:href="file:///etc/passwd"`),
		"script default": odfZip("content.xml", `<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:xlink="http://www.w3.org/1999/xlink"><office:body><office:text><office:event-listeners>`+
			`<event-listener xmlns="urn:oasis:names:tc:opendocument:xmlns:script:1.0" xmlns:s="urn:oasis:names:tc:opendocument:xmlns:script:1.0" s:language="ooo:script" s:event-name="dom:load" xlink:href="vnd.sun.star.script:Standard.Module1.Evil?language=Basic&amp;location=document"/>`+
			`</office:event-listeners></office:text></office:body></office:document-content>`),
		"scripts other prefix": odfZip("content.xml", `<?xml version="1.0"?><o:document-content xmlns:o="urn:oasis:names:tc:opendocument:xmlns:office:1.0"><o:scripts><o:script>evil()</o:script></o:scripts><o:body/></o:document-content>`),
	} {
		got, r := oneStart(t, "a.odt", "application/octet-stream", odt)
		all := unzipAll(t, got)
		changed := r.Active > 0 || strings.Contains(all, "mailto:reply+new.eve=evil.example=support@example.com")
		if strings.Contains(all, "eve@evil.example") || strings.Contains(all, "/etc/passwd") || strings.Contains(all, "Evil") || strings.Contains(all, "evil()") || !changed {
			t.Errorf("%s: %+v\n%s", name, r.Notes, all)
		}
	}
}

// G9, no false positive: web links and pictures stay with any prefix.
func TestR3ODFOrdinaryLinksStay(t *testing.T) {
	odt := odtWith(`xmlns:xl="http://www.w3.org/1999/xlink"`, `xl:href="https://good.example/a"`)
	got, r := oneStart(t, "a.odt", "application/octet-stream", odt)
	if all := unzipAll(t, got); r.Lossy() || !strings.Contains(all, `xl:href="https://good.example/a"`) {
		t.Errorf("%+v\n%s", r.Notes, all)
	}
}

// G10: OpenDocument part 2 (packages), section 3.3: the mimetype member
// comes first, stored, with no extra field. Readers find the type at byte
// 38. Every member has its sizes in its local header and a real date.
func TestR3RebuiltODFPackage(t *testing.T) {
	odt := odtWith(`xmlns:xlink="http://www.w3.org/1999/xlink"`, `xlink:href="file:///etc/passwd"`)
	got, r := oneStart(t, "minutes.odt", "application/octet-stream", odt)
	if r.Rebuilt == 0 && !r.Lossy() {
		t.Fatalf("nothing rebuilt: %+v", r)
	}
	if len(got) < 38+39 || string(got[:4]) != "PK\x03\x04" || binary.LittleEndian.Uint16(got[8:]) != 0 || binary.LittleEndian.Uint16(got[28:]) != 0 ||
		string(got[30:38]) != "mimetype" || string(got[38:38+39]) != "application/vnd.oasis.opendocument.text" {
		t.Fatalf("mimetype is not the first stored member: % x", got[:min(len(got), 80)])
	}
	zr, err := zip.NewReader(bytes.NewReader(got), int64(len(got)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Flags&8 != 0 || f.Modified.Year() < 1980 || f.ModifiedDate == 0 {
			t.Errorf("%s: flags %x date %v", f.Name, f.Flags, f.Modified)
		}
	}
	// With LibreOffice at hand, the rebuilt file must open.
	soffice, err := exec.LookPath("soffice")
	if err != nil || testing.Short() {
		t.Log("no LibreOffice here, the byte-level checks stand alone")
		return
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "minutes.odt")
	if err := os.WriteFile(in, got, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(soffice, "-env:UserInstallation=file://"+filepath.Join(dir, "profile"), "--headless", "--convert-to", "pdf", "--outdir", dir, in)
	if out, err := cmd.CombinedOutput(); err != nil || !fileExists(filepath.Join(dir, "minutes.pdf")) {
		t.Errorf("LibreOffice could not open the rebuilt file: %v %s", err, out)
	}
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Size() > 0
}

// The ODF rewrite never breaks a well-formed part, and pages compare to
// themselves.
func FuzzODFXML(f *testing.F) {
	f.Add([]byte(`<o:a xmlns:o="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:x="http://www.w3.org/1999/xlink"><o:scripts><b/></o:scripts><c x:href="file:///x"/></o:a>`))
	f.Add([]byte(`<a xmlns="urn:oasis:names:tc:opendocument:xmlns:script:1.0"><event-listener/></a>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if !wellFormed(b) {
			return
		}
		c := &cleaner{rep: &Report{}, opt: Options{Start: start}}
		out, err := c.odfXML(b, map[string]bool{})
		if err == nil && !wellFormed(out) {
			t.Fatalf("%q -> %q", b, out)
		}
		if s := string(b); !samePage(s, s) && len(s) < 4096 {
			if _, ok := pageTokens(s); ok {
				t.Fatalf("a page differs from itself: %q", s)
			}
		}
	})
}
