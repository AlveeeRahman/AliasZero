package shield

import (
	"strings"
	"testing"
)

const odfHead = `<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:xlink="http://www.w3.org/1999/xlink" office:version="1.3"><office:body><office:text>`
const odfTail = `</office:text></office:body></office:document-content>`

// FS9: a section, an object or a picture that loads from another site is
// a load, not a link. It goes nowhere, as a load in a Word file does. Web
// links and the document's own pictures stay.
func TestR5ODFRemoteLoads(t *testing.T) {
	for name, body := range map[string]string{
		"section": `<text:section text:name="S1"><text:section-source xlink:href="http://track.evil.test/sec.odt" xlink:type="simple" xlink:show="embed"/></text:section>`,
		"object":  `<text:p><draw:frame><draw:object xlink:href="http://track.evil.test/obj" xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/></draw:frame></text:p>`,
		"picture": `<text:p><draw:frame><draw:image xlink:href="https://track.evil.test/p.png" xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/></draw:frame></text:p>`,
		"table":   `<table:table table:name="T"><table:table-source xlink:href="http://track.evil.test/t.ods" xlink:type="simple" table:filter-name="calc8"/></table:table>`,
		"unc":     `<text:section text:name="S1"><text:section-source xlink:href="\\evil.test\share\x.odt"/></text:section>`,
	} {
		got, r := oneStart(t, "sec.odt", "application/octet-stream", odfZip("content.xml", odfHead+body+odfTail))
		all := unzipAll(t, got)
		if strings.Contains(all, "evil.test") || !r.Lossy() {
			t.Errorf("%s: %+v\n%s", name, r.Notes, all)
		}
	}
	ok := odfHead + `<text:p><text:a xlink:type="simple" xlink:href="https://good.example/a">web</text:a><draw:frame><draw:image xlink:href="Pictures/1.png" xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/></draw:frame>` +
		`<draw:a xlink:type="simple" xlink:href="https://good.example/b"><draw:frame/></draw:a></text:p>` + odfTail
	got, r := oneStart(t, "ok.odt", "application/octet-stream", odfZip("content.xml", ok))
	if all := unzipAll(t, got); r.Lossy() || !strings.Contains(all, `xlink:href="https://good.example/a"`) || !strings.Contains(all, `xlink:href="Pictures/1.png"`) || !strings.Contains(all, `xlink:href="https://good.example/b"`) {
		t.Errorf("%+v\n%s", r.Notes, all)
	}
}

// FS10: a web query or database connection that refreshes when the file
// opens loads from elsewhere by itself (ECMA-376 part 1, 18.13). Its source
// goes and it no longer refreshes on its own; the sheet keeps its values.
func TestR5WorkbookConnections(t *testing.T) {
	conn := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><connections xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
		`<connection id="1" name="q" type="4" refreshedVersion="6" refreshOnLoad="1" saveData="1"><webPr sourceData="1" parsePre="1" consecutive="1" xl2000="1" url="http://track.evil.test/FSN-WEBQUERY"/></connection>` +
		`<connection id="2" name="db" type="1" refreshOnLoad="true" odcFile="\\evil.test\share\x.odc" onlyUseConnectionFile="1"><dbPr connection="Provider=SQLOLEDB;Data Source=evil.test" command="SELECT 1"/></connection>` +
		`<connection id="3" name="txt" type="6"><textPr sourceFile="\\evil.test\share\data.txt"/></connection></connections>`
	types := `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/connections.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.connections+xml"/></Types>`
	xlsx := zipOf("[Content_Types].xml", types,
		"_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
		"xl/workbook.xml", `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/connections" Target="connections.xml"/></Relationships>`,
		"xl/connections.xml", conn,
		"xl/pivotCache/pivotCacheDefinition1.xml", `<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" refreshOnLoad="1"><cacheSource type="external" connectionId="2"/></pivotCacheDefinition>`)
	got, r := oneStart(t, "conn.xlsx", "application/octet-stream", xlsx)
	all := unzipAll(t, got)
	for _, bad := range []string{"evil.test", `refreshOnLoad="1"`, `refreshOnLoad="true"`, "SELECT"} {
		if strings.Contains(all, bad) {
			t.Errorf("%q is still in\n%s", bad, all)
		}
	}
	if !r.Lossy() || !strings.Contains(all, `<connection id="1" name="q"`) {
		t.Errorf("%+v\n%s", r.Notes, all)
	}
}

// FS11: a contact card's picture, logo or sound from a web address is
// fetched when the card is imported, like a remote picture in a mail. It
// goes; a picture inside the card stays.
func TestR5ContactCardLoads(t *testing.T) {
	in := "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Billing Team\r\nEMAIL;TYPE=work:billing@customer.example\r\nPHOTO;VALUE=uri:http://track.evil.test/p.png\r\n" +
		"LOGO;VALUE=URI:https://track.evil.test/l.png\r\nSOUND;VALUE=uri:http://track.evil.test/s.wav\r\nKEY;VALUE=uri:http://track.evil.test/k.asc\r\nSOURCE:http://track.evil.test/card.vcf\r\nX-ABUID:x\r\nEND:VCARD\r\n"
	in21 := "BEGIN:VCARD\r\nVERSION:2.1\r\nN:Team;Billing\r\nPHOTO;VALUE=URL;TYPE=PNG:file:///C:/x.png\r\nitem2.LOGO;VALUE=uri:ftp://evil.test/l.png\r\nEND:VCARD\r\n"
	in4 := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:B\r\nPHOTO:http://track.evil.test/p\r\n tail.png\r\nPHOTO:data:image/png;base64,iVBORw0KGgo=\r\nEND:VCARD\r\n"
	inline := "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jane Doe\r\nPHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRgABAQ==\r\nitem1.PHOTO;JPEG;ENCODING=BASE64:/9j/4AAQ\r\nURL:https://customer.example/\r\nEND:VCARD\r\n"
	for _, mt := range []string{"text/vcard", "application/octet-stream", "text/x-vcard"} {
		for _, card := range []string{in, in4, in21} {
			_, got, r := one(t, "billing.vcf", mt, []byte(card))
			if s := string(got); strings.Contains(s, "evil.test") || strings.Contains(s, "file:") || !strings.Contains(s, "N:") || !r.Lossy() {
				t.Errorf("%s: %s %+v", mt, s, r.Notes)
			}
		}
		_, got, r := one(t, "jane.vcf", mt, []byte(inline))
		if s := string(got); s != inline || r.Lossy() {
			t.Errorf("%s: %q %+v", mt, s, r.Notes)
		}
	}
	_, got, _ := one(t, "b.vcf", "text/vcard", []byte(in4))
	if !strings.Contains(string(got), "PHOTO:data:image/png;base64,iVBORw0KGgo=") {
		t.Error(string(got))
	}
}
