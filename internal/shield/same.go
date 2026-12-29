package shield

import (
	"bytes"
	"mime"
	"net/textproto"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// A signed mail passes as it came only when the clean copy would show the
// reader exactly the same thing, since the original bytes bring back all
// that the cleaner left out. These functions compare the part that came with
// the part the cleaner wrote. Anything renamed, removed, retyped or written
// another way is a change. Counting each thing the cleaner leaves out, one by
// one, missed some (comments, titles, S/MIME names), so the result is
// compared as a whole instead.

// differs reports whether p, the part the cleaner wrote for the part h and
// body, is not the same part. The parts of a multipart are compared one by
// one, so only its type counts here. Text and pages are compared by what
// they say, in the cleaner's text branch.
func differs(h textproto.MIMEHeader, body []byte, p *out) bool {
	if p == nil {
		return true // left out
	}
	ct := h.Get("Content-Type")
	mt, params, err := mime.ParseMediaType(ct)
	switch {
	case ct == "":
		mt, params = "text/plain", nil
	case err != nil:
		return true // a mail app makes something of it, the copy has a type of its own
	}
	pmt, pparams, err := mime.ParseMediaType(p.head.Get("Content-Type"))
	if err != nil {
		return true
	}
	if strings.HasPrefix(mt, "multipart/") {
		return pmt != mt
	}
	if bytes.Equal(body, p.body) && sameFields(h, p.head) {
		return false // passed as it came
	}
	// A file sent as application/octet-stream opens by its name, so a type
	// that names what it is changes nothing.
	if pmt != mt && mt != "application/octet-stream" {
		return true
	}
	name, pname := partName(h, params), partName(p.head, pparams)
	// A file that came without a name gets a plain one, with no ending, so
	// it does not open any other way.
	made := name == "" && path.Ext(pname) == ""
	if !made && (!strings.EqualFold(name, pname) || shownAs(h, name) != shownAs(p.head, pname)) {
		return true
	}
	if name == "" && (mt == "text/plain" || mt == "text/html") {
		return false // the text branch compared the words
	}
	in, err1 := decode(h.Get("Content-Transfer-Encoding"), body)
	got, err2 := decode(p.head.Get("Content-Transfer-Encoding"), p.body)
	return err1 != nil || err2 != nil || !bytes.Equal(in, got)
}

func sameFields(a, b textproto.MIMEHeader) bool {
	for _, f := range contentFields {
		if a.Get(f) != b.Get(f) {
			return false
		}
	}
	return true
}

// shownAs is how a mail app shows a part: inline, or as an attachment, which
// a part with a name and no disposition is too.
func shownAs(h textproto.MIMEHeader, name string) string {
	d, _, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	if d == "" && name != "" || d != "inline" && d != "" {
		return "attachment"
	}
	return d
}

// samePage reports whether rebuilt, the page the cleaner wrote for orig,
// shows the same elements with the same attributes, styles and words, and
// nothing else: no comment, title, header element or attribute the cleaner
// left out. Both are read by the same HTML parser, so they are compared as
// the trees a mail app builds, not as bytes.
func samePage(orig, rebuilt string) bool {
	a, ok := pageTokens(orig)
	if !ok {
		return false
	}
	b, ok := pageTokens(rebuilt)
	return ok && slices.Equal(a, b)
}

// pageTokens writes the tree of a page as a list. The doctype and the
// html, head and body elements the cleaner always writes are not in it,
// nor are space between elements, the link type the cleaner adds, an empty
// picture text, the margins of the body and the declarations of a character
// set or a phone's view, which show no words.
func pageTokens(s string) ([]string, bool) {
	doc, err := html.ParseWithOptions(strings.NewReader(s), html.ParseOptionEnableScripting(false))
	if err != nil {
		return nil, false
	}
	var out []string
	ok := true
	var walk func(n *html.Node, d int)
	walk = func(n *html.Node, d int) {
		if d > maxHTMLDepth+8 || len(out) > 1<<20 {
			ok = false
			return
		}
		switch n.Type {
		case html.DoctypeNode:
			return
		case html.CommentNode:
			out = append(out, "!"+n.Data)
			return
		case html.TextNode:
			if strings.Trim(n.Data, " \t\n\f\r") != "" {
				out = append(out, "t"+n.Data)
			}
			return
		case html.ElementNode:
			wrapper := n.Namespace == "" && (n.DataAtom == atom.Html || n.DataAtom == atom.Head || n.DataAtom == atom.Body)
			if n.Namespace == "" && n.DataAtom == atom.Meta && plainMeta(n) {
				return
			}
			attrs := pageAttrs(n)
			if !wrapper {
				out = append(out, "<"+n.Namespace+" "+n.Data+" "+strings.Join(attrs, " "))
			} else if len(attrs) > 0 {
				out = append(out, "@"+n.Data+" "+strings.Join(attrs, " "))
			}
			for k := n.FirstChild; k != nil; k = k.NextSibling {
				walk(k, d+1)
			}
			if !wrapper {
				out = append(out, ">")
			}
			return
		}
		for k := n.FirstChild; k != nil; k = k.NextSibling {
			walk(k, d+1)
		}
	}
	walk(doc, 0)
	return out, ok
}

// pageAttrs are the attributes of n in one written form.
func pageAttrs(n *html.Node) []string {
	var out []string
	for _, a := range n.Attr {
		k, v := a.Namespace+":"+a.Key, strings.TrimSpace(a.Val)
		if a.Namespace == "" {
			switch {
			case n.DataAtom == atom.A && a.Key == "rel":
				continue
			case n.DataAtom == atom.Img && a.Key == "alt" && v == "":
				continue
			case n.DataAtom == atom.Html && (a.Key == "lang" || a.Key == "dir" || strings.HasPrefix(a.Key, "xmlns")):
				continue
			case n.DataAtom == atom.Body && a.Key == "bgcolor" && white(v):
				continue // the page is white already
			case quietAttr[a.Key] && len(v) <= 200 && !orderRe.MatchString(strings.NewReplacer("-", " ", "_", " ").Replace(v)):
				// Without a style sheet, which is a change of its own, these
				// show nothing; an AI reads them, so they must give no orders.
				continue
			case a.Key == "style":
				v = pageStyle(v, n.DataAtom == atom.Body)
				if v == "" {
					continue
				}
			case a.Key == "href" || a.Key == "src":
				if u, err := url.Parse(v); err == nil {
					v = u.String()
				}
			default:
				v = strings.ToLower(v)
			}
		}
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// white reports the colour of a page that has none set.
func white(v string) bool {
	c, ok := rgb(colour(v))
	return ok && c == [4]float64{255, 255, 255, 1}
}

// quietAttr are attributes the cleaner leaves out that change nothing a
// reader sees: names for style sheets, the role a screen reader announces,
// where a link opens.
var quietAttr = map[string]bool{"class": true, "id": true, "role": true, "target": true, "lang": true, "aria-hidden": true}

// pageStyle is a style attribute in one written form: each declaration in
// lower case and colours as the cleaner writes them, in order of name. The
// margins and padding of the body only place the page.
func pageStyle(s string, body bool) string {
	var ds []string
	for _, d := range styleDecls(s) {
		k, v, ok := strings.Cut(d, ":")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
		if !ok || k == "" || v == "" {
			if strings.TrimSpace(d) != "" {
				ds = append(ds, strings.ToLower(strings.TrimSpace(d)))
			}
			continue
		}
		if body && (strings.HasPrefix(k, "margin") || strings.HasPrefix(k, "padding") || (k == "background-color" || k == "background") && white(v)) {
			continue
		}
		if k == "background" && len(fields(v)) == 1 && colour(v) != "" {
			k = "background-color"
		}
		if colourKey[k] && colour(v) != "" {
			v = colour(v)
		}
		ds = append(ds, k+":"+v)
	}
	sort.Strings(ds)
	return strings.Join(ds, ";")
}

// styleDecls splits a style attribute at the semicolons outside quotes and
// parentheses, as parseStyle does.
func styleDecls(s string) []string {
	var out []string
	depth, start := 0, 0
	var q byte
	for i := 0; i < len(s); i++ {
		switch b := s[i]; {
		case q != 0:
			if b == q {
				q = 0
			}
		case b == '"' || b == '\'':
			q = b
		case b == '(':
			depth++
		case b == ')' && depth > 0:
			depth--
		case b == ';' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// plainMeta is a meta element that shows no words: a character set, or a
// short setting for phones and dark mode.
func plainMeta(n *html.Node) bool {
	if attr(n, "charset") == "" && attr(n, "name") == "" {
		return false
	}
	for _, a := range n.Attr {
		switch {
		case a.Namespace != "":
			return false
		case a.Key == "charset":
		case a.Key == "name":
			switch strings.ToLower(strings.TrimSpace(a.Val)) {
			case "viewport", "format-detection", "x-apple-disable-message-reformatting", "color-scheme", "supported-color-schemes":
			default:
				return false
			}
		case a.Key == "content":
			if len(a.Val) > 200 || orderRe.MatchString(a.Val) || strings.ContainsFunc(a.Val, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" =,.;:-", r))
			}) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
