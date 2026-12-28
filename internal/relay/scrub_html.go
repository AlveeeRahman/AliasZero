package relay

import (
	"bytes"
	"html"
	"regexp"
	"sort"
	"strings"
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
	v := &htmlView{text: make([]byte, 0, len(raw))}
	if withMap {
		v.at = make([]viewUnit, 0, len(raw))
	}
	emit := func(s []byte, start, end int) {
		if withMap {
			for range s {
				v.at = append(v.at, viewUnit{int32(start), int32(end)})
			}
		}
		v.text = append(v.text, s...)
	}
	for i := 0; i < len(raw); {
		if noTags {
			if e := tagEnd(raw, i); e > i {
				if withMap {
					v.tags = append(v.tags, viewUnit{int32(i), int32(e)})
				}
				if blockTag(raw[i:e]) {
					// A mail app starts a new line here, so text on
					// either side does not run together.
					emit([]byte{'\n'}, i, e)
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
		}
		emit(raw[i:i+1], i, i+1)
		i++
	}
	return v
}

// span is the raw range that the view bytes text[a:b] come from.
func (v *htmlView) span(a, b int) (int, int) {
	return int(v.at[a].start), int(v.at[b-1].end)
}

// tagsIn returns the tags left out of the view that lie inside raw[start:end],
// so a replacement keeps the markup around it whole.
func (v *htmlView) tagsIn(raw []byte, start, end int) []byte {
	var out []byte
	i := sort.Search(len(v.tags), func(i int) bool { return int(v.tags[i].start) >= start })
	for ; i < len(v.tags) && int(v.tags[i].end) <= end; i++ {
		out = append(out, raw[v.tags[i].start:v.tags[i].end]...)
	}
	return out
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

// viewPass finds the owner's addresses and names in one view of raw and
// replaces the raw bytes behind each one.
func (s *scrubber) viewPass(raw []byte, noTags bool) []byte {
	if !s.has(newHTMLView(raw, noTags, false).text) {
		return raw
	}
	v := newHTMLView(raw, noTags, true)
	var edits []viewEdit
	add := func(a, b int, repl string) {
		if a >= b {
			return
		}
		start, end := v.span(a, b)
		r := append([]byte(repl), v.tagsIn(raw, start, end)...)
		edits = append(edits, viewEdit{start, end, r})
	}
	for _, m := range s.re.FindAllSubmatchIndex(v.text, -1) {
		add(m[4], m[5], s.replace)
	}
	for _, n := range s.names {
		for _, m := range n.re.FindAllSubmatchIndex(v.text, -1) {
			add(m[6], m[7], n.repl)
		}
	}
	if len(edits) == 0 {
		return raw
	}
	s.found = true
	return applyEdits(raw, edits)
}

// htmlLeak reports whether raw, read as a mail app shows HTML, names an
// owner address or the owner's name where it labels an address.
func (s *scrubber) htmlLeak(raw []byte) bool {
	return s.has(newHTMLView(raw, false, false).text) || s.has(newHTMLView(raw, true, false).text)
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
		b = s.viewPass(b, false)
		b = s.viewPass(b, true)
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
