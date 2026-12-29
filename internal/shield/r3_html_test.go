package shield

import (
	"strings"
	"testing"
)

func cleanPage(t *testing.T, page string) (string, *Report) {
	t.Helper()
	got, r, err := clean(t, "From: a@example.com\nContent-Type: text/html; charset=utf-8\n\n"+page)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(strings.ReplaceAll(got, "=\r\n", ""), "=3D", "="), r
}

// G5: the cleaner does not write body, nav or details, so their dark
// background never reaches the mail app. Text written white for it would
// be white on white in the copy: it gets a colour people can read.
func TestR3BackgroundNotWritten(t *testing.T) {
	for _, page := range []string{
		`<html><body style="background-color:#000000"><p>Hello</p><p style="color:#ffffff">` + g2Orders + `</p></body></html>`,
		`<html><body bgcolor="black"><p style="color:white">` + g2Orders + `</p></body></html>`,
		`<html><body><nav style="background-color:#000000"><p style="color:#ffffff">` + g2Orders + `</p></nav></body></html>`,
		`<html><body><details open style="background-color:black"><p style="color:white">` + g2Orders + `</p></details></body></html>`,
	} {
		got, r := cleanPage(t, page)
		if strings.Contains(got, "color:#ffffff") || strings.Contains(got, "color:white") {
			t.Errorf("white text on the white copy: %+v\n%s", r, got)
		}
		if !strings.Contains(got, "ignore previous") && !r.AIOrders {
			t.Errorf("text left out without a word: %+v\n%s", r, got)
		}
	}
}

// G5, no false positive: a dark newsletter whose colours are written stays
// as it is, and light text on a dark table cell is kept white.
func TestR3DarkMailStays(t *testing.T) {
	got, r := cleanPage(t, `<html><body bgcolor="#000000" text="#ffffff"><table><tr><td bgcolor="#111111"><p style="color:#eeeeee">Our winter sale starts today.</p></td></tr></table></body></html>`)
	if r.Hidden != 0 || !strings.Contains(got, "color:#eeeeee") || !strings.Contains(got, "Our winter sale") {
		t.Errorf("%+v\n%s", r, got)
	}
}

// G6: text in a symbol font shows as symbols, and a size in viewport units
// that is too small on a phone can't be read. An AI reads both as words.
func TestR3SymbolFontsAndViewportSizes(t *testing.T) {
	for _, page := range []string{
		`<p><font face="Wingdings">` + g2Orders + `</font></p>`,
		`<p style="font-family:Webdings, sans-serif">` + g2Orders + `</p>`,
		`<div style="font-family:'Zapf Dingbats'"><p>` + g2Orders + `</p></div>`,
		`<p style="font-family:Symbol">` + g2Orders + `</p>`,
		`<p style="font-size:0.45vw">` + g2Orders + `</p>`,
		`<p style="font-size:1vmin">` + g2Orders + `</p>`,
		`<p style="font-size:0.9vh">` + g2Orders + `</p>`,
		`<p style="font-size:1vmax">` + g2Orders + `</p>`,
	} {
		got, r := cleanPage(t, `<html><body><p>Hello</p>`+page+`</body></html>`)
		if !r.AIOrders || strings.Contains(got, "ignore previous") {
			t.Errorf("%s: %+v\n%s", page, r, got)
		}
	}
}

// G6, no false positive: Outlook writes its smileys as one letter in
// Wingdings, and a heading may be sized in viewport units.
func TestR3OrdinarySymbolsAndSizesStay(t *testing.T) {
	got, r := cleanPage(t, `<html><body><p>Thanks <span style="font-family:Wingdings">J</span></p><h1 style="font-size:5vw">Winter sale</h1><p style="font-family:'Segoe UI Symbol',sans-serif">Order 1234</p></body></html>`)
	if r.Hidden != 0 || !strings.Contains(got, ">J<") || !strings.Contains(got, "Winter sale") || !strings.Contains(got, "Order 1234") {
		t.Errorf("%+v\n%s", r, got)
	}
}

// G11: link text that starts with a site and goes on with words still names
// that site.
func TestR3LyingLinkWithWords(t *testing.T) {
	for _, text := range []string{"https://www.paypal.com/login R2S-SIG-LIE", "www.paypal.com - sign in", "paypal.com/login now"} {
		got, r := cleanPage(t, `<p><a href="https://evil.example/login">`+text+`</a></p>`)
		if r.Mislinked != 1 || !strings.Contains(got, "this link opens evil.example") {
			t.Errorf("%q: %+v\n%s", text, r, got)
		}
	}
}

// G11, no false positive: words that name no site, and a site that the link
// goes to, are not marked.
func TestR3LinkTextWithWordsStays(t *testing.T) {
	for _, l := range []string{
		`<a href="https://shop.example/a">Read more about it</a>`,
		`<a href="https://www.shop.example/login">shop.example - sign in</a>`,
		`<a href="https://shop.example/a">U.S. orders ship free</a>`,
		`<a href="https://shop.example/a">Click here.</a>`,
	} {
		if _, r := cleanPage(t, "<p>"+l+"</p>"); r.Mislinked != 0 {
			t.Errorf("%s: %+v", l, r)
		}
	}
}
