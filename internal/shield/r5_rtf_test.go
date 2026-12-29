package shield

import (
	"strings"
	"testing"
)

// FS3, FS4, FS8: a field in an RTF file is read the way Word reads it, the
// text of its \fldinst group with the groups joined and the control words
// and line breaks left out (RTF 1.9.1, "Fields"). One that runs, loads or
// writes mail loses its instruction, and its last shown result stays.
func TestR5RTFFieldsThatAct(t *testing.T) {
	pad := strings.Repeat(`{\b0}`, 20)
	for name, in := range map[string]string{
		"dde-pad.rtf":    `{\rtf1\ansi{\field\flddirty{\*\fldinst ` + pad + ` DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc"}{\fldrslt Total}}}`,
		"dde-split.rtf":  `{\rtf1\ansi{\field{\*\fldinst {D}{DE}{AUTO c:\\windows\\system32\\cmd.exe "/k calc"}}{\fldrslt Total}}}`,
		"dde-nl.rtf":     "{\\rtf1\\ansi{\\field\n{\\*\\fldinst\n DDE\r\nAUTO c:\\\\windows\\\\system32\\\\cmd.exe \"/k calc\"}{\\fldrslt Total}}}",
		"dde-hex.rtf":    `{\rtf1\ansi{\field{\*\fldinst \'44\'44EAUTO c:\\windows\\system32\\cmd.exe "/k calc"}{\fldrslt Total}}}`,
		"dde-u.rtf":      `{\rtf1\ansi{\field{\*\fldinst \uc1\u68?\u68?EAUTO c:\\windows\\system32\\cmd.exe}{\fldrslt Total}}}`,
		"dde-nostar.rtf": `{\rtf1\ansi{\field{\fldinst DDE c:\\windows\\system32\\cmd.exe x}{\fldrslt Total}}}`,
		"dde-nested.rtf": `{\rtf1\ansi{\field{\*\fldinst {\field{\*\fldinst QUOTE "DDEAUTO"}{\fldrslt DDEAUTO}} c:\\windows\\system32\\cmd.exe}{\fldrslt Total}}}`,
		"incpic.rtf":     `{\rtf1\ansi{\field{\*\fldinst INCLUDEPICTURE "http://track.evil.test/p.png" \\d}{\fldrslt Total}}}`,
		"inctext.rtf":    `{\rtf1\ansi{\field{\*\fldinst INCLUDETEXT "\\\\\\\\evil.test\\\\share\\\\x.docx"}{\fldrslt Total}}}`,
		"mailto2.rtf":    `{\rtf1\ansi Pay here: {\field{\*\fldinst HYPERLINK "mailto:a@evil.test,b@evil.test"}{\fldrslt Total}}}`,
		"letter.doc":     `{\rtf1\ansi{\field{\*\fldinst DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc"}{\fldrslt Total}}}`,
	} {
		got, r := oneStart(t, name, "application/rtf", []byte(in))
		s := string(got)
		low := strings.ToLower(s)
		for _, bad := range []string{"cmd.exe", "track.evil", "evil.test", "mailto", "ddeauto c", "dde c"} {
			if strings.Contains(low, bad) {
				t.Errorf("%s: %q is still in\n%s", name, bad, s)
			}
		}
		if !strings.Contains(s, `{\fldrslt Total}`) || !strings.HasPrefix(s, `{\rtf1`) || !r.Lossy() || len(r.Withheld()) != 0 {
			t.Errorf("%s: %s %+v", name, s, r.Notes)
		}
		if len(r.Notes) == 0 {
			continue
		}
		if n := r.Notes[0]; !strings.HasSuffix(n.Name, ".rtf") && !strings.HasSuffix(n.Name, ".doc") {
			t.Errorf("%s: named %q", name, n.Name)
		}
	}
}

// FS4: a mail link in an RTF file writes to the start address, as a mail
// link in a page does, also when its target is written with escapes.
func TestR5RTFMailLinkGoesToTheStartAddress(t *testing.T) {
	for _, in := range []string{
		`{\rtf1\ansi Pay here: {\field{\*\fldinst HYPERLINK "mailto:eve@evil.test?subject=pay"}{\fldrslt Pay here}}}`,
		`{\rtf1\ansi Pay here: {\field{\*\fldinst {HYPERLINK }{"mai}{lto:eve\'40evil.test?subject=pay"}}{\fldrslt Pay here}}}`,
	} {
		got, r := oneStart(t, "mailto.rtf", "application/rtf", []byte(in))
		want := `{\field{\*\fldinst HYPERLINK "mailto:reply+new.eve=evil.test=support@example.com?subject=pay"}{\fldrslt Pay here}}`
		if s := string(got); !strings.Contains(s, want) || strings.Contains(s, "eve@evil") || r.Lossy() {
			t.Errorf("%s\n%s %+v", in, s, r.Notes)
		}
	}
}

// Ordinary fields, such as page numbers, dates and web links, stay, and an
// ordinary RTF letter comes byte for byte.
func TestR5RTFOrdinaryFieldsStay(t *testing.T) {
	for _, in := range []string{
		`{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}\f0\fs22 Dear Sam,\par Page {\field{\*\fldinst {\b PAGE}}{\fldrslt 1}} of {\field{\*\fldinst NUMPAGES \\* MERGEFORMAT}{\fldrslt 2}}\par}`,
		`{\rtf1\ansi See {\field{\*\fldinst HYPERLINK "https://example.org/help"}{\fldrslt our help page}} or {\field{\*\fldinst DATE \\@ "d MMMM yyyy"}{\fldrslt 1 May 2026}}.\par}`,
		`{\rtf1\ansi Written to {\field{\*\fldinst HYPERLINK "mailto:support@example.com"}{\fldrslt support}}.\par}`,
		`{\rtf1\ansi A {\b bold} word and a \'e9 and \u8364? and {\*\generator Riched20 10.0.19041}\par}`,
	} {
		got, r := oneStart(t, "letter.rtf", "application/rtf", []byte(in))
		if string(got) != in || r.Lossy() {
			t.Errorf("%s\n%s %+v", in, got, r.Notes)
		}
	}
}

// RTF reads \uN as a signed 16-bit number, a negative one counting from
// 65536 (RTF 1.9.1, "Unicode RTF"). A number outside that range is not RTF:
// it must not wrap around into a letter, as \u4294967364 would become "D",
// so a field that hides its instruction that way is not read as harmless.
func TestR5RTFUnicodeOutOfRange(t *testing.T) {
	for _, in := range []string{
		`{\rtf1\ansi{\field{\*\fldinst \uc1\u4294967364?\u4294967364?EAUTO c:\\windows\\system32\\cmd.exe}{\fldrslt Total}}}`,
		`{\rtf1\ansi{\field{\*\fldinst \uc1\u65604?DEAUTO c:\\windows\\system32\\cmd.exe}{\fldrslt Total}}}`,
		`{\rtf1\ansi{\field{\*\fldinst \uc1\u-32837?DEAUTO c:\\windows\\system32\\cmd.exe}{\fldrslt Total}}}`,
	} {
		got, _ := oneStart(t, "x.rtf", "application/rtf", []byte(in))
		if strings.Contains(strings.ToLower(string(got)), "cmd.exe") {
			t.Errorf("%s: the instruction is still in\n%s", in, got)
		}
	}
	for in, want := range map[string]string{
		`{\rtf1\ansi{\field{\*\fldinst HYPERLINK "https://x.test/\uc1\u-3913?"}{\fldrslt a}}}`:  "\uF0B7",
		`{\rtf1\ansi{\field{\*\fldinst HYPERLINK "https://x.test/\uc1\u20320?"}{\fldrslt a}}}`:  "你",
		`{\rtf1\ansi{\field{\*\fldinst HYPERLINK "https://x.test/\uc1\u32767?"}{\fldrslt a}}}`:  "\u7FFF",
		`{\rtf1\ansi{\field{\*\fldinst HYPERLINK "https://x.test/\uc1\u-32768?"}{\fldrslt a}}}`: "\u8000",
	} {
		fs, ok := rtfFields([]byte(in))
		if !ok || len(fs) != 1 || !strings.Contains(fs[0].text.String(), want) {
			t.Errorf("%s: ok %v, want %q in the field", in, ok, want)
		}
	}
}
