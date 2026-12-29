package shield

import (
	"strings"
	"testing"
)

// F6: text files whose ending makes Windows, Office or macOS fetch, build or
// set something when they are opened are taken out, whatever their type.
func TestR1TextFilesThatAct(t *testing.T) {
	for name, data := range map[string]string{
		"report.iqy":               "WEB\r\n1\r\nhttp://track.example/q\r\n",
		"files.searchConnector-ms": `<?xml version="1.0"?><searchConnectorDescription xmlns="http://schemas.microsoft.com/windows/2009/searchConnector"><simpleLocation><url>\\track.example@SSL\DavWWWRoot\x</url></simpleLocation></searchConnectorDescription>`,
		"build.vcxproj":            `<?xml version="1.0"?><Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><Target Name="PreBuild"><Exec Command="calc"/></Target></Project>`,
		"app.csproj":               `<Project Sdk="Microsoft.NET.Sdk"></Project>`,
		"all.sln":                  "Microsoft Visual Studio Solution File, Format Version 12.00\r\n",
		"wifi.mobileconfig":        `<?xml version="1.0"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string></dict></plist>`,
		"share.fileloc":            `<?xml version="1.0"?><plist version="1.0"><dict><key>URL</key><string>file:///Volumes/share/x.app</string></dict></plist>`,
		"site.inetloc":             `<?xml version="1.0"?><plist version="1.0"><dict><key>URL</key><string>https://example.com</string></dict></plist>`,
	} {
		for _, mt := range []string{"application/octet-stream", "audio/mpeg", "text/plain"} {
			if _, _, r := one(t, name, mt, []byte(data)); len(r.Withheld()) != 1 {
				t.Errorf("%s as %s: %+v", name, mt, r.Notes)
			}
		}
	}
}

// F6: cells that a table program would run as a formula start with ' in
// the copy (OWASP CSV injection). Numbers keep their sign.
func TestR1CSVFormulas(t *testing.T) {
	in := "Name,Total,Note\r\n=cmd|' /C calc'!A0,12,ok\r\n\"=HYPERLINK(\"\"http://track.example/\"\",\"\"x\"\")\",-5,+1 555 0100\r\n@SUM(A1),-1.5e3,-2+3\r\n\xef\xbb\xbfx,\t=1,a;=2\r\n"
	_, got, r := one(t, "totals.csv", "text/csv", []byte(in))
	s := string(got)
	for _, want := range []string{"'=cmd|", `"'=HYPERLINK(`, ",-5,", "'+1 555 0100", "'@SUM(A1)", ",-1.5e3,", "'-2+3", "'\t=1", "a;'=2", "Name,Total,Note\r\n"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %q", want, s)
		}
	}
	if len(r.Notes) != 1 || r.Notes[0].Action != Cleaned {
		t.Errorf("%+v", r.Notes)
	}
	// A leading byte order mark does not hide a formula.
	if _, got, _ := one(t, "b.csv", "application/octet-stream", []byte("\xef\xbb\xbf=1+1,2\r\n")); !strings.HasPrefix(string(got), "\xef\xbb\xbf'=1+1,") {
		t.Errorf("%q", got)
	}
	// Tab separated values: an empty cell stays empty.
	if _, got, _ := one(t, "c.tsv", "text/tab-separated-values", []byte("a\t\tb\n=1\t-3\n")); string(got) != "a\t\tb\n'=1\t-3\n" {
		t.Errorf("%q", got)
	}
}

// An ordinary export with negative numbers, dates and quoted text passes
// unchanged and without a note.
func TestR1OrdinaryCSVUnchanged(t *testing.T) {
	in := "date,amount,description\r\n2026-12-01,-12.50,\"Coffee, large\"\r\n2026-12-02,+3,Refund\r\n2026-12-03,\"-1,234.00\",Rent\r\n"
	if _, got, r := one(t, "bank.csv", "text/csv", []byte(in)); string(got) != in || len(r.Notes) != 0 {
		t.Errorf("%q %+v", got, r.Notes)
	}
	if _, got, r := one(t, "notes.txt", "text/plain", []byte("=== Heading ===\n- item\n")); string(got) != "=== Heading ===\n- item\n" || len(r.Notes) != 0 {
		t.Errorf("%q %+v", got, r.Notes)
	}
}

// A UTF-16 table hides no formula, and a dash or a currency amount is no
// formula.
func TestR1CSVMore(t *testing.T) {
	u16 := []byte{0xff, 0xfe}
	for _, r := range "a,=1+1\r\n" {
		u16 = append(u16, byte(r), 0)
	}
	if _, got, r := one(t, "u.csv", "text/csv", u16); !strings.Contains(string(got), "'=1+1") || len(r.Notes) != 1 {
		t.Errorf("%q %+v", got, r.Notes)
	}
	in := "item,amount,note\r\nTea,-$4.50,-\r\nCake,-€3,--\r\n"
	if _, got, r := one(t, "shop.csv", "text/csv", []byte(in)); string(got) != in || len(r.Notes) != 0 {
		t.Errorf("%q %+v", got, r.Notes)
	}
}
