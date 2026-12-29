package relay

import (
	"bytes"
	"html"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// An HTML part can write an address so that the bytes don't spell it but
// the customer's mail app shows it whole: a character as an entity
// (&#111;wner, &#x40;, &period;), an empty tag between two characters
// (owner<span></span>@, owner@<wbr>example), or a link with its letters
// percent-encoded (mailto:%6F%77ner%40example.com). The scrubber reads such a
// part as the mail app shows it, finds the address there, and replaces the
// raw bytes that make it up.

// viewUnit is one character of the shown text and the raw bytes it comes
// from.
type viewUnit struct {
	start, end int32 // raw[start:end] makes up this character
}

// htmlView is how an HTML part reads once entities and percent escapes are
// decoded. With noTags, tags and comments are left out of it, so text split
// by an empty tag reads whole. at maps each view byte to its raw bytes.
type htmlView struct {
	text []byte
	at   []viewUnit
	tags []viewUnit // the tags left out, in raw order
}

var entityRe = regexp.MustCompile(`^&(?:#[0-9]{1,8};?|#[xX][0-9a-fA-F]{1,7};?|[A-Za-z][A-Za-z0-9]{1,31};?)`)

// tagEnd returns the end of the tag or comment that starts at raw[i], or -1
// when raw[i] does not start one (HTML5 section 13.2.5: "<" followed by a
// letter, "/", "!" or "?").
func tagEnd(raw []byte, i int) int {
	if i+1 >= len(raw) || raw[i] != '<' {
		return -1
	}
	c := raw[i+1]
	if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '/' || c == '!' || c == '?') {
		return -1
	}
	if bytes.HasPrefix(raw[i:], []byte("<!--")) {
		if j := bytes.Index(raw[i+4:], []byte("-->")); j >= 0 {
			return i + 4 + j + 3
		}
		return len(raw)
	}
	// Quoted attribute values may hold ">".
	quote := byte(0)
	for j := i + 1; j < len(raw); j++ {
		switch b := raw[j]; {
		case quote != 0:
			if b == quote {
				quote = 0
			}
		case b == '"' || b == '\'':
			quote = b
		case b == '>':
			return j + 1
		}
	}
	return len(raw)
}

func ishexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// newHTMLView builds the shown text of raw. The map back to raw bytes costs
// eight bytes per byte, so it is built only when withMap is set, once a
// match is known to be there. A message is at most a few tens of MiB, well
// inside int32.
func newHTMLView(raw []byte, noTags, withMap bool) *htmlView {
	return buildHTMLView(raw, viewOpts{noTags: noTags, withMap: withMap})
}

// viewOpts says how to read an HTML part. With hidden, an element that CSS
// or the hidden attribute hides is left out of the view, as a mail app
// shows nothing of it, so text on either side reads as one word.
type viewOpts struct {
	noTags, withMap, hidden bool
}

func buildHTMLView(raw []byte, o viewOpts) *htmlView {
	v := &htmlView{text: make([]byte, 0, len(raw))}
	if o.withMap {
		v.at = make([]viewUnit, 0, len(raw))
	}
	emit := func(s []byte, start, end int) {
		if o.withMap {
			for range s {
				v.at = append(v.at, viewUnit{int32(start), int32(end)})
			}
		}
		v.text = append(v.text, s...)
	}
	// An element that forces its text right to left (<bdo dir=rtl>, or CSS
	// unicode-bidi: bidi-override with direction: rtl) shows it backwards,
	// as a bidi override does. It is marked in the view with RLO or LRO and
	// PDF, which foldText reads.
	type override struct {
		name  string
		depth int
	}
	var overrides []override
	budget := 4*len(raw) + 64 // bytes the search for hidden elements' ends may read
	for i := 0; i < len(raw); {
		if o.noTags {
			if e := tagEnd(raw, i); e > i {
				tag := raw[i:e]
				name, closing := tagName(tag)
				if o.hidden && !closing && name != "" && hiddenTag(name, tag) {
					if end := elementEnd(raw, e, name, tag, &budget); end > e {
						e = end
					}
				}
				if o.withMap {
					v.tags = append(v.tags, viewUnit{int32(i), int32(e)})
				}
				if blockTag(raw[i:min(e, i+len(tag))]) {
					// A mail app starts a new line here, so text on
					// either side does not run together.
					emit([]byte{'\n'}, i, e)
				}
				switch n := len(overrides); {
				case name == "":
				case !closing && !voidTag(name) && !bytes.HasSuffix(tag, []byte("/>")):
					if r := tagOverride(name, tag); r != 0 {
						overrides = append(overrides, override{name: name})
						emit([]byte(string(r)), i, e)
					} else if n > 0 && overrides[n-1].name == name {
						overrides[n-1].depth++
					}
				case closing && n > 0 && overrides[n-1].name == name:
					if overrides[n-1].depth > 0 {
						overrides[n-1].depth--
					} else {
						overrides = overrides[:n-1]
						emit([]byte(string(rune(bidiPDF))), i, e)
					}
				}
				i = e
				continue
			}
		}
		switch raw[i] {
		case '&':
			if m := entityRe.Find(raw[i:]); m != nil {
				if dec := html.UnescapeString(string(m)); dec != string(m) {
					emit([]byte(dec), i, i+len(m))
					i += len(m)
					continue
				}
			}
		case '%':
			// A percent escape of a printable ASCII character, as a link
			// may write any letter of an address (RFC 3986 section 2.1).
			if i+2 < len(raw) && ishexByte(raw[i+1]) && ishexByte(raw[i+2]) {
				if c := unhex(raw[i+1])<<4 | unhex(raw[i+2]); c > 0x20 && c < 0x7f {
					emit([]byte{c}, i, i+3)
					i += 3
					continue
				}
			}
		case '\\':
			// A CSS escape, as generated content (content: "...") or a
			// style may write a character (CSS Syntax Level 3, 4.3.7).
			if r, n := cssEscape(raw[i:]); n > 0 {
				emit([]byte(string(r)), i, i+n)
				i += n
				continue
			}
		}
		emit(raw[i:i+1], i, i+1)
		i++
	}
	return v
}

// cssEscape reads a CSS escape at the start of b: a backslash and one to six
// hex digits with one optional white space after them, or a backslash and
// any other printable character. n is 0 when b does not start one.
func cssEscape(b []byte) (rune, int) {
	if len(b) < 2 || b[0] != '\\' {
		return 0, 0
	}
	j := 1
	var r rune
	for j < len(b) && j < 7 && ishexByte(b[j]) {
		r = r<<4 | rune(unhex(b[j]))
		j++
	}
	if j == 1 {
		if c := b[1]; c > 0x20 && c < 0x7f {
			return rune(c), 2
		}
		return 0, 0
	}
	if r == 0 || r > unicode.MaxRune || r >= 0xD800 && r <= 0xDFFF {
		r = unicode.ReplacementChar
	}
	if j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\f') {
		j++
	} else if j+1 < len(b) && b[j] == '\r' && b[j+1] == '\n' {
		j += 2
	}
	return r, j
}

// tagName is the lower-case element name of a tag, and whether it closes an
// element. Comments and declarations have no name.
func tagName(tag []byte) (string, bool) {
	t := tag[1:]
	closing := len(t) > 0 && t[0] == '/'
	if closing {
		t = t[1:]
	}
	n := 0
	for n < len(t) && (t[n] >= 'a' && t[n] <= 'z' || t[n] >= 'A' && t[n] <= 'Z' || t[n] >= '0' && t[n] <= '9' || t[n] == ':' || t[n] == '-') {
		n++
	}
	return strings.ToLower(string(t[:n])), closing
}

// tagAttrs reads a tag's attributes, names in lower case. The first of a
// repeated name counts, as in HTML.
func tagAttrs(tag []byte) map[string]string {
	attrs := map[string]string{}
	t := bytes.TrimSuffix(bytes.TrimSuffix(tag, []byte(">")), []byte("/"))
	i := 1
	for i < len(t) && t[i] != ' ' && t[i] != '\t' && t[i] != '\n' && t[i] != '\r' && t[i] != '\f' && t[i] != '/' {
		i++
	}
	space := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '/' }
	for i < len(t) {
		for i < len(t) && space(t[i]) {
			i++
		}
		a := i
		for i < len(t) && !space(t[i]) && t[i] != '=' {
			i++
		}
		name := strings.ToLower(string(t[a:i]))
		val := ""
		for i < len(t) && (t[i] == ' ' || t[i] == '\t') {
			i++
		}
		if i < len(t) && t[i] == '=' {
			i++
			for i < len(t) && (t[i] == ' ' || t[i] == '\t') {
				i++
			}
			if i < len(t) && (t[i] == '"' || t[i] == '\'') {
				q := t[i]
				i++
				b := i
				for i < len(t) && t[i] != q {
					i++
				}
				val = string(t[b:i])
				i++
			} else {
				b := i
				for i < len(t) && !space(t[i]) {
					i++
				}
				val = string(t[b:i])
			}
		}
		if name != "" {
			if _, ok := attrs[name]; !ok {
				attrs[name] = html.UnescapeString(val)
			}
		}
	}
	return attrs
}

var (
	hiddenStyleRe = regexp.MustCompile(`(?i)(?:^|[;\s{])(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|font-size\s*:\s*0*(?:\.0*)?(?:px|pt|em|rem|%|ex|ch|vw|vh)?\s*(?:!important\s*)?(?:;|$)|opacity\s*:\s*0*(?:\.0*)?\s*(?:!important\s*)?(?:;|$))`)
	rtlStyleRe    = regexp.MustCompile(`(?i)direction\s*:\s*rtl`)
	ltrStyleRe    = regexp.MustCompile(`(?i)direction\s*:\s*ltr`)
	overrideRe    = regexp.MustCompile(`(?i)unicode-bidi\s*:\s*(?:bidi-override|isolate-override)`)
)

// hiddenTag reports whether an opening tag hides its element: the hidden
// attribute, or an inline style with display: none, visibility: hidden, a
// zero font size or zero opacity. Elements whose content is never shown
// count too.
func hiddenTag(name string, tag []byte) bool {
	switch name {
	case "script", "template", "head", "title":
		return true
	}
	a := tagAttrs(tag)
	if _, ok := a["hidden"]; ok {
		return true
	}
	return hiddenStyleRe.MatchString(a["style"])
}

// tagOverride is RLO or LRO when an opening tag forces its text's
// direction, and 0 otherwise.
func tagOverride(name string, tag []byte) rune {
	a := tagAttrs(tag)
	dir := strings.ToLower(strings.TrimSpace(a["dir"]))
	style := a["style"]
	if name != "bdo" && !overrideRe.MatchString(style) {
		return 0
	}
	switch {
	case rtlStyleRe.MatchString(style), !ltrStyleRe.MatchString(style) && dir == "rtl":
		return bidiRLO
	case name == "bdo" && dir != "ltr" && !ltrStyleRe.MatchString(style):
		return 0 // a bdo without a direction does nothing
	}
	return bidiLRO
}

// voidTags are the elements that have no end tag (HTML section 13.1.2).
var voidTags = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true, "input": true,
	"link": true, "meta": true, "param": true, "source": true, "track": true, "wbr": true,
}

func voidTag(name string) bool { return voidTags[name] }

// elementEnd returns the end of the element whose opening tag ends at
// raw[from], past its matching end tag, or -1 when it has none, is void or
// the search would read more than budget allows. An element without an end
// tag is not counted as hidden, so the text after it is still read.
func elementEnd(raw []byte, from int, name string, open []byte, budget *int) int {
	if voidTag(name) || bytes.HasSuffix(open, []byte("/>")) {
		return -1
	}
	depth := 0
	for i := from; i < len(raw); {
		if *budget <= 0 {
			return -1
		}
		j := bytes.IndexByte(raw[i:], '<')
		if j < 0 {
			*budget -= len(raw) - i
			return -1
		}
		*budget -= j + 1
		i += j
		e := tagEnd(raw, i)
		if e <= i {
			i++
			continue
		}
		if n, closing := tagName(raw[i:e]); n == name {
			switch {
			case closing && depth == 0:
				return e
			case closing:
				depth--
			case !bytes.HasSuffix(raw[i:e], []byte("/>")):
				depth++
			}
		}
		i = e
	}
	return -1
}

type viewEdit struct {
	start, end int
	repl       []byte
}

// applyEdits replaces raw ranges, which must not overlap, from last to first.
func applyEdits(raw []byte, edits []viewEdit) []byte {
	if len(edits) == 0 {
		return raw
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	var out []byte
	last := 0
	for _, e := range edits {
		if e.start < last {
			continue
		}
		out = append(out, raw[last:e.start]...)
		out = append(out, e.repl...)
		last = e.end
	}
	return append(out, raw[last:]...)
}

// htmlModes are the ways an HTML part is read: as written with entities
// decoded, with tags left out, and with hidden elements left out too.
var htmlModes = []viewOpts{{}, {noTags: true}, {noTags: true, hidden: true}}

// viewPass finds the owner's addresses and names in one view of raw and
// replaces the raw bytes behind each one.
func (s *scrubber) viewPass(raw []byte, o viewOpts) []byte {
	if !s.has(buildHTMLView(raw, o).text) {
		return raw
	}
	o.withMap = true
	v := buildHTMLView(raw, o)
	fv, ok := foldText(v.text, v.at, true)
	if !ok || !s.plainHas(fv.text) {
		fv = foldView{v.text, v.at}
	}
	edits := s.foldEdits(fv, keepTags(raw, v.tags))
	if len(edits) == 0 {
		return raw
	}
	s.found = true
	return applyEdits(raw, edits)
}

// htmlLeak reports whether raw, read as a mail app shows HTML, names an
// owner address or the owner's name where it labels an address.
func (s *scrubber) htmlLeak(raw []byte) bool {
	for _, o := range htmlModes {
		if s.has(buildHTMLView(raw, o).text) {
			return true
		}
	}
	return false
}

// html scrubs an HTML part: first the bytes as written, then the text as
// shown. ok is false when the owner's address is still readable after a few
// rounds, which no real mail app's HTML needs.
func (s *scrubber) html(b []byte) ([]byte, bool) {
	if s.has(b) {
		b = s.text(b)
	}
	for range 4 {
		if !s.htmlLeak(b) {
			return b, true
		}
		for _, o := range htmlModes {
			b = s.viewPass(b, o)
		}
		if s.has(b) {
			b = s.text(b)
		}
	}
	return b, !s.htmlLeak(b)
}

// isHTML reports whether a part is shown as HTML, by its type or its file
// name.
func isHTML(mt, name string) bool {
	n := strings.ToLower(name)
	return mt == "text/html" || mt == "application/xhtml+xml" || strings.HasSuffix(n, ".htm") || strings.HasSuffix(n, ".html") || strings.HasSuffix(n, ".xhtml")
}

// blockTags are the elements a mail app shows on a line of their own (HTML
// Living Standard, section 15.3.3), and the ones that show something in
// place of text.
var blockTags = map[string]bool{
	"address": true, "article": true, "aside": true, "blockquote": true, "br": true, "caption": true, "center": true,
	"dd": true, "details": true, "dialog": true, "dir": true, "div": true, "dl": true, "dt": true, "fieldset": true,
	"figcaption": true, "figure": true, "footer": true, "form": true, "h1": true, "h2": true, "h3": true, "h4": true,
	"h5": true, "h6": true, "header": true, "hgroup": true, "hr": true, "img": true, "input": true, "legend": true,
	"li": true, "listing": true, "main": true, "menu": true, "nav": true, "ol": true, "p": true, "plaintext": true,
	"pre": true, "section": true, "summary": true, "table": true, "tbody": true, "td": true, "tfoot": true, "th": true,
	"thead": true, "tr": true, "ul": true, "xmp": true, "body": true, "html": true, "head": true, "title": true,
	"iframe": true, "object": true, "video": true, "audio": true, "svg": true, "textarea": true, "select": true, "button": true,
}

// blockTag reports whether tag, a whole "<...>", opens or closes an element
// in blockTags.
func blockTag(tag []byte) bool {
	t := bytes.TrimPrefix(tag[1:], []byte("/"))
	n := 0
	for n < len(t) && (t[n] >= 'a' && t[n] <= 'z' || t[n] >= 'A' && t[n] <= 'Z' || t[n] >= '0' && t[n] <= '9') {
		n++
	}
	return blockTags[strings.ToLower(string(t[:n]))]
}
