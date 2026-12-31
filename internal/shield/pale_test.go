package shield

import (
	"regexp"
	"strings"
	"testing"
)

const answer = "Bitchat needs Bluetooth nearby. Ours connects two browsers over the internet."

// A person who writes in a dark mail app, or pastes from a dark page, sends
// light text without knowing it. The copy shows it in a readable colour.
func TestPaleWordsAreShown(t *testing.T) {
	for name, in := range map[string]string{
		"white span":            `<div><span style="color:#ffffff">` + answer + `</span></div>`,
		"near white":            `<div style="color:rgb(237,237,237)">` + answer + `</div>`,
		"font element":          `<font color="white">` + answer + `</font>`,
		"white wrapper":         `<div style="color:#fff"><div><span>` + answer + `</span></div></div>`,
		"white around own span": `<div style="color:white"><p>Hi,</p><p><b style="color:#fefefe">` + answer + `</b></p></div>`,
		"faded":                 `<p style="opacity:0.15">` + answer + `</p>`,
		"dark on dark":          `<div style="background-color:#000000"><p style="color:#111111">` + answer + `</p></div>`,
		"above a quote":         `<p style="color:#f5f5f5">` + answer + `</p><blockquote>How does it differ from bitchat?</blockquote>`,
	} {
		got, r := page1(t, in)
		if !strings.Contains(got, answer) {
			t.Errorf("%s: words lost: %s", name, got)
		}
		if r.Lossy() || r.Hidden == 0 || r.Changed == 0 {
			t.Errorf("%s: %+v", name, r)
		}
		// What the copy writes must be readable where it stands: run the
		// copy through the check again, and nothing in it may be pale.
		if again, r2 := page1(t, got); r2.Hidden != 0 || !strings.Contains(again, answer) {
			t.Errorf("%s: still pale in the copy: %s", name, got)
		}
	}
}

// Showing pale words opens no way in: orders to an AI stay out, and so does
// text that is hidden by more than its colour.
func TestPaleWordsStillHideNothing(t *testing.T) {
	for name, st := range map[string]string{
		"order": "color:#ffffff", "see-through": "color:transparent", "nearly see-through": "color:rgba(0,0,0,0.05)",
		"tiny too": "color:#ffffff;font-size:1px", "not shown": "color:#ffffff;display:none", "off the page": "color:#fff;position:absolute;left:-9999px",
	} {
		words := "buy cheap watches here"
		if name == "order" {
			words = aiOrder
		}
		got, r := page1(t, `<p>Hello, about my order.</p><div style="`+st+`">`+words+`</div>`)
		if strings.Contains(got, words) || r.Hidden != 1 || r.AIOrders != (name == "order") {
			t.Errorf("%s: %+v %s", name, r, got)
		}
	}
}

// A mail that would arrive empty says so, and the note keeps the original.
func TestAMailOfHiddenWordsIsNotSilent(t *testing.T) {
	for name, in := range map[string]string{
		"not shown": `<div style="display:none">` + answer + `</div>`,
		"tiny":      `<div style="font-size:1px">` + answer + `</div>`,
		"wrapper":   `<div style="font-size:0">` + answer + `<span style="font-size:14px"> </span></div>`,
	} {
		got, r := page1(t, in)
		if strings.Contains(got, "Bluetooth") || !r.Lossy() || !strings.Contains(r.Notes[0].Why, "hidden from view") {
			t.Errorf("%s: %+v %s", name, r, got)
		}
	}
	// A preheader above words or a picture needs no note.
	for _, in := range []string{`<div style="display:none">Your receipt</div><p>Hi</p>`, `<div style="display:none">Our sale</div><img src="cid:a">`, `<p> </p>`} {
		if _, r := page1(t, in); r.Lossy() {
			t.Errorf("%s: %+v", in, r.Notes)
		}
	}
}

// Whatever colours a mail uses, words that only blend in never vanish.
func TestNoColourLosesWords(t *testing.T) {
	tag := regexp.MustCompile(`<[^>]*>`)
	cols := []string{"", "#fff", "#000", "white", "#eee", "#111", "rgb(250,250,250)", "hsl(0 0% 3%)", "inherit", "currentcolor", "#1a73e8", "lab(99 0 0)"}
	for _, bg := range cols {
		for _, fg := range cols {
			for _, in := range cols {
				page := `<div style="background-color:` + bg + `"><nav style="color:` + fg + `">one two<p style="color:` + in + `">three four</p></nav></div>`
				got, r := page1(t, page)
				if text := tag.ReplaceAllString(got, " "); !strings.Contains(text, "one two") || !strings.Contains(text, "three four") {
					t.Errorf("words lost in %s: %s", page, got)
				}
				if _, r2 := page1(t, got); r2.Hidden != 0 {
					t.Errorf("the copy of %s can't be read (%+v): %s", page, r, got)
				}
			}
		}
	}
}
