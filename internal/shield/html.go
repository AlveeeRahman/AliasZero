package shield

import (
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"golang.org/x/text/unicode/norm"
)

const maxHTMLDepth = 200

// kept are the elements that are written again. None of them holds raw text,
// loads anything by itself or reacts to a click, so the page a mail app reads
// is the page written here (no mutation XSS).
var kept = map[atom.Atom]bool{}

// dropped are left out together with what is inside them.
var dropped = map[atom.Atom]bool{}

func init() {
	for _, a := range []atom.Atom{atom.A, atom.Abbr, atom.Address, atom.Article, atom.Aside, atom.B, atom.Bdi, atom.Big, atom.Blockquote, atom.Br,
		atom.Caption, atom.Center, atom.Cite, atom.Code, atom.Col, atom.Colgroup, atom.Dd, atom.Del, atom.Dfn, atom.Div, atom.Dl, atom.Dt, atom.Em,
		atom.Figcaption, atom.Figure, atom.Font, atom.Footer, atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6, atom.Header, atom.Hr, atom.I,
		atom.Img, atom.Ins, atom.Kbd, atom.Li, atom.Main, atom.Mark, atom.Ol, atom.P, atom.Pre, atom.Q, atom.S, atom.Samp, atom.Section, atom.Small,
		atom.Span, atom.Strike, atom.Strong, atom.Sub, atom.Sup, atom.Table, atom.Tbody, atom.Td, atom.Tfoot, atom.Th, atom.Thead, atom.Time,
		atom.Tr, atom.Tt, atom.U, atom.Ul, atom.Var, atom.Wbr} {
		kept[a] = true
	}
	for _, a := range []atom.Atom{atom.Script, atom.Iframe, atom.Object, atom.Embed, atom.Applet, atom.Svg, atom.Math, atom.Template, atom.Select,
		atom.Textarea, atom.Audio, atom.Video, atom.Canvas, atom.Frame, atom.Frameset, atom.Input, atom.Base, atom.Meta, atom.Link, atom.Style,
		atom.Head, atom.Title, atom.Noscript, atom.Noembed, atom.Noframes, atom.Xmp, atom.Plaintext, atom.Param, atom.Source, atom.Track, atom.Map,
		atom.Area, atom.Datalist, atom.Option, atom.Dialog} {
		dropped[a] = true
	}
}

// loads are attributes that make a mail app fetch something from the
// internet. They are never written, and each one counts as a remote load.
var loads = map[string]bool{"background": true, "srcset": true, "poster": true, "ping": true, "lowsrc": true, "dynsrc": true}

// quiet are dropped elements every honest newsletter has, so leaving them out
// is not worth a word.
var quiet = map[atom.Atom]bool{atom.Meta: true, atom.Link: true, atom.Style: true, atom.Head: true, atom.Title: true, atom.Noscript: true, atom.Base: true}

type page struct {
	c    *cleaner
	b    strings.Builder
	name string // what the notes call this page
	// shown says the copy has words or a picture, and lost that words were
	// left out because nobody could see them.
	shown, lost bool
}

func (c *cleaner) html(s, name string) string {
	doc, err := html.ParseWithOptions(strings.NewReader(s), html.ParseOptionEnableScripting(false))
	if err != nil {
		// Too deeply nested, or worse. The words are kept, the page is not.
		c.rep.Active++
		c.rep.note(Cleaned, name, "the page was built to confuse mail apps, so only its text was kept")
		return "<!DOCTYPE html><html><body><pre>" + html.EscapeString(c.text(strip(s))) + "</pre></body></html>"
	}
	p := &page{c: c, name: name}
	p.b.WriteString("<!DOCTYPE html><html><body>")
	l := look{fg: "#000000", ink: "#000000", bg: "#ffffff", out: "#ffffff"}
	if strings.Contains(strings.ToLower(s), "<style") {
		l.bg = "" // a style sheet may paint anything
	}
	p.kids(doc, l, 0)
	p.b.WriteString("</body></html>")
	if p.lost && !p.shown {
		// An empty mail with no word about it would look like the sender's
		// doing. The note has the original kept.
		c.rep.note(Cleaned, name, "all of its words were hidden from view, so they were left out")
	}
	return p.b.String()
}

// strip gives the plain words of a page without building its tree.
func strip(s string) string {
	z := html.NewTokenizer(strings.NewReader(s))
	var b strings.Builder
	skip := 0
	for {
		switch z.Next() {
		case html.ErrorToken:
			return b.String()
		case html.TextToken:
			if skip == 0 {
				b.Write(z.Text())
			}
		case html.StartTagToken:
			if n, _ := z.TagName(); atom.Lookup(n) == atom.Script || atom.Lookup(n) == atom.Style {
				skip++
			}
		case html.EndTagToken:
			if n, _ := z.TagName(); (atom.Lookup(n) == atom.Script || atom.Lookup(n) == atom.Style) && skip > 0 {
				skip--
			}
		}
	}
}

func (p *page) kids(n *html.Node, l look, depth int) {
	for k := n.FirstChild; k != nil; k = k.NextSibling {
		p.node(k, l, depth)
	}
}

func (p *page) node(n *html.Node, l look, depth int) {
	switch n.Type {
	case html.TextNode:
		if l.size() < minFont && strings.TrimSpace(n.Data) != "" {
			// Words right inside a wrapper too small to read.
			p.c.rep.Hidden++
			plain, _, tags := visible(n.Data)
			p.c.orders(plain + " " + tags)
			p.lost = true
			return
		}
		t := p.c.text(n.Data)
		p.shown = p.shown || strings.TrimSpace(t) != ""
		p.b.WriteString(html.EscapeString(t))
		return
	case html.ElementNode:
	case html.CommentNode:
		// Left out. Nobody sees a comment, or the page old Outlook shows in a
		// conditional one, but an AI that reads the mail reads both.
		p.unseen(strip(n.Data))
		return
	default: // doctypes
		return
	}
	for _, k := range []string{"title", "aria-label", "aria-description"} {
		p.unseen(attr(n, k)) // never written, and only an AI reads them
	}
	if n.Namespace != "" || dropped[n.DataAtom] {
		p.gone(n, 0)
		return
	}
	if n.DataAtom == atom.Details && !hasAttr(n, "open") {
		// What a closed details element holds besides its summary is not
		// shown until someone opens it. The copy shows it.
		for k := n.FirstChild; k != nil; k = k.NextSibling {
			if k.Type != html.ElementNode || k.DataAtom != atom.Summary {
				p.unseen(textOf(k, 4000))
			}
		}
	}
	if riskyCSS(attr(n, "style")) {
		p.c.rep.Sheets++
	}
	st := parseStyle(attr(n, "style"))
	if out := hidden(n, st, l); out || pale(n, st, l) {
		words := strings.TrimSpace(textOf(n, 4000))
		plain, _, tags := visible(words)
		if words != "" {
			p.c.rep.Hidden++
			p.c.orders(plain + " " + tags)
		}
		if out || orderRe.MatchString(strings.Join(strings.Fields(plain+" "+tags), " ")) {
			p.lost = p.lost || words != ""
			return
		}
		// Pale words may be all the sender wrote, so the copy shows them in
		// a colour people can read. Words in plain sight hide nothing.
		p.c.rep.Changed++
	}
	written := depth <= maxHTMLDepth && kept[n.DataAtom]
	around := l
	l = l.with(n, st)
	if !written {
		// An element that is not written paints nothing in the copy: its
		// text keeps the colours written around it, and a background that
		// mail apps paint or leave out as they like says nothing for sure.
		l.out, l.ink = around.out, around.ink
		if l.bg != around.bg {
			l.bg = ""
		}
	}
	// The style sheet that gave a button its dark background is gone, so its
	// white text goes back to the normal colour. The copy is judged by the
	// colours it writes.
	if yes, ok := faint(l.ink, l.out, 0); written && ok && yes {
		p.c.rep.Changed++
		delete(st, "color")
		l.ink = "#000000"
		if y, _ := faint(l.ink, l.out, 0); y {
			l.ink = "#ffffff"
		}
		st["color"] = l.ink
		if strings.Contains(st["background-color"]+" "+st["background"], "currentcolor") {
			// It would follow the new text colour.
			delete(st, "background")
			st["background-color"] = l.out
		}
	}
	if !written {
		if n.DataAtom == atom.Button || n.DataAtom == atom.Label || n.DataAtom == atom.Form {
			p.c.rep.Active++
		}
		p.kids(n, l, depth+1)
		return
	}
	if n.DataAtom == atom.Img {
		before := p.b.Len()
		p.img(n, st)
		p.shown = p.shown || p.b.Len() > before
		return
	}
	tag := n.DataAtom.String()
	p.b.WriteString("<" + tag)
	for _, a := range n.Attr {
		if a.Namespace == "" {
			if v, ok := plainAttr(n.DataAtom, a.Key, a.Val); ok {
				p.b.WriteString(" " + a.Key + `="` + html.EscapeString(v) + `"`)
			}
		}
		if loads[a.Key] {
			p.c.rep.Remote++
		}
		if len(a.Key) > 2 && strings.HasPrefix(a.Key, "on") {
			p.c.rep.Active++
			p.embedded()
		}
	}
	if dropsStyle(attr(n, "style"), st) {
		p.c.rep.Changed++
	}
	if s := st.write(); s != "" {
		p.b.WriteString(` style="` + html.EscapeString(s) + `"`)
	}
	host := ""
	if n.DataAtom == atom.A {
		var href string
		if href, host = p.link(attr(n, "href")); href != "" {
			p.b.WriteString(` href="` + html.EscapeString(href) + `" rel="noopener noreferrer nofollow"`)
		}
	}
	p.b.WriteString(">")
	switch n.DataAtom {
	case atom.Br, atom.Hr, atom.Col, atom.Wbr:
		return
	}
	p.kids(n, l, depth+1)
	p.b.WriteString("</" + tag + ">")
	if host != "" {
		if said := namedSite(textOf(n, 300)); said != "" && !sameSite(said, host) {
			p.c.rep.Mislinked++
			p.b.WriteString(html.EscapeString(" (this link opens " + host + ")"))
		}
	}
}

// gone counts what an element that is left out would have done. A parser
// moves a script at the top of a page into the head, so the elements nobody
// needs to hear about are searched too.
func (p *page) gone(n *html.Node, depth int) {
	if n.Type == html.CommentNode {
		p.unseen(strip(n.Data))
	}
	if n.Type != html.ElementNode || depth > maxHTMLDepth {
		return
	}
	// The words of a title, a description for search engines, data for the
	// mail app and the like are never shown, but an AI that reads the mail
	// reads them.
	if depth == 0 && n.DataAtom != atom.Style {
		p.unseen(textOf(n, 4000))
	}
	p.unseen(attr(n, "content"))
	// Style sheets, a base address and header orders load or move things,
	// so a signed mail that had them gets the clean copy.
	if n.DataAtom == atom.Link || n.DataAtom == atom.Base || n.DataAtom == atom.Meta && attr(n, "http-equiv") != "" {
		p.c.rep.Remote++
	}
	switch {
	case n.DataAtom == atom.Style:
		css := textOf(n, 200000)
		if riskyCSS(css) {
			p.c.rep.Sheets++
		}
		if strings.TrimSpace(css) != "" {
			p.c.rep.Changed++ // a style sheet can hide text as well as a style can
		}
		return
	case n.DataAtom == atom.Script && strings.EqualFold(strings.TrimSpace(attr(n, "type")), "application/ld+json"):
		return // order and flight details for the mail app, never run
	case n.DataAtom == atom.Meta && strings.EqualFold(attr(n, "http-equiv"), "refresh"), !quiet[n.DataAtom]:
		p.c.rep.Active++
		p.embedded()
		return
	}
	for k := n.FirstChild; k != nil; k = k.NextSibling {
		p.gone(k, depth+1)
	}
}

// unseen judges words the reader never sees, which the copy leaves out or
// shows: when they give an AI orders, they count as hidden text.
func (p *page) unseen(s string) {
	if strings.TrimSpace(s) == "" {
		return
	}
	plain, _, tags := visible(s)
	if orderRe.MatchString(strings.Join(strings.Fields(plain+" "+tags), " ")) {
		p.c.rep.Hidden++
		p.c.orders(plain + " " + tags)
	}
}

func hasAttr(n *html.Node, k string) bool {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == k {
			return true
		}
	}
	return false
}

// link keeps web, mail and phone links. It returns the host of a web link.
func (p *page) link(v string) (string, string) {
	v = strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f {
			return -1
		}
		return r
	}, v)
	v, _, _ = visible(v)
	if v == "" || len(v) > 8000 || strings.Contains(v, `\`) {
		return "", ""
	}
	u, err := url.Parse(v)
	if err != nil {
		return "", ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" || u.Hostname() == "" {
			return "", ""
		}
		// https://bank.example@evil.example reads as the bank.
		u.User = nil
		host := hostForm(u.Hostname())
		if len(p.c.rep.Links) < 500 {
			p.c.rep.Links = append(p.c.rep.Links, host)
		}
		return u.String(), host
	case "mailto":
		return p.mailto(u), ""
	case "tel":
		return u.String(), ""
	case "":
		return "", "" // a link inside the page, which has no names to go to
	}
	p.c.rep.Active++
	p.c.rep.note(Cleaned, p.name, "it had a link that starts a program instead of opening a web page")
	return "", ""
}

// mailto writes a mail link again (RFC 6068). With Options.Start it goes to
// the start address of the one address it writes to, with its subject and
// body. A link to more than one address, or to something that is not an
// address, can't be one start address, so it loses its target.
func (p *page) mailto(u *url.URL) string {
	out, ok := p.c.mailLink(u)
	if !ok {
		p.c.rep.Active++
		p.c.rep.note(Cleaned, p.name, "a mail link that would have written from your own address lost its target")
	}
	return out
}

// mailLink is a mail link written again for Options.Start, wherever it was
// found: in a page, a document or a PDF. ok is false when the link can't
// be one start address and must lose its target.
func (c *cleaner) mailLink(u *url.URL) (string, bool) {
	st := c.opt.Start
	if st == nil {
		return u.String(), true
	}
	to, err := url.PathUnescape(u.Opaque)
	if err != nil {
		return "", false
	}
	raw, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", false
	}
	q := url.Values{} // field names are case-insensitive (RFC 6068 section 2)
	for k, v := range raw {
		q[strings.ToLower(k)] = append(q[strings.ToLower(k)], v...)
	}
	var rcpts []string
	for _, v := range append(strings.Split(to, ","), q["to"]...) {
		if v = strings.TrimSpace(v); v != "" {
			rcpts = append(rcpts, v)
		}
	}
	// Cc and Bcc are left out: an answer through the support address goes
	// to the one customer (AGENTS.md, "Sending mail for the owner").
	if len(rcpts) != 1 {
		return "", false
	}
	addr := rcpts[0]
	if !st.ours(addr) {
		if addr = st.address(addr); addr == "" {
			return "", false
		}
	}
	for k := range q {
		if k != "subject" && k != "body" {
			c.rep.Changed++ // cc, bcc and the like are left out
			break
		}
	}
	if addr != rcpts[0] {
		c.rep.Changed++
	}
	out := "mailto:" + addr
	var keep []string
	for _, k := range []string{"subject", "body"} {
		if v := q.Get(k); v != "" {
			keep = append(keep, k+"="+strings.ReplaceAll(url.QueryEscape(v), "+", "%20"))
		}
	}
	if len(keep) > 0 {
		out += "?" + strings.Join(keep, "&")
	}
	return out, true
}

// urlPrep is what a URL reader makes of s before it looks for the scheme:
// control characters and spaces at both ends are taken off, and tabs and
// line breaks anywhere (WHATWG URL Standard, the basic URL parser). A
// browser, pdf.js and the readers built on them turn "\x01mai\tlto:x" into
// a mail link.
func urlPrep(s string) string {
	s = strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
	if strings.ContainsAny(s, "\t\n\r") {
		s = strings.Map(func(r rune) rune {
			if r == '\t' || r == '\n' || r == '\r' {
				return -1
			}
			return r
		}, s)
	}
	return s
}

// mailText is mailLink for a link written as text, such as the target of a
// document's hyperlink. It returns the new target, or "" when the link
// loses it. A target that is not a mail link comes back as it is.
func (c *cleaner) mailText(t string) (string, bool) {
	v := urlPrep(t)
	if len(v) < 7 || !strings.EqualFold(v[:7], "mailto:") || c.opt.Start == nil {
		return t, false
	}
	u, err := url.Parse("mailto:" + v[7:])
	if err != nil || u.Opaque == "" && u.RawQuery == "" {
		return "", true
	}
	out, ok := c.mailLink(u)
	if !ok {
		return "", true
	}
	return out, true
}

// ours reports an address on one of the support domains.
func (s *Start) ours(addr string) bool {
	_, dom, ok := strings.Cut(strings.ToLower(addr), "@")
	for _, o := range s.Ours {
		if ok && strings.EqualFold(dom, o) {
			return true
		}
	}
	return false
}

// address is the start address for addr, or "" when addr is not one plain
// address, as the relay reads a start address back.
func (s *Start) address(addr string) string {
	a, err := mail.ParseAddress(addr)
	if err != nil || !strings.EqualFold(a.Address, addr) {
		return ""
	}
	local, dom, ok := strings.Cut(strings.ToLower(a.Address), "@")
	if !ok || local == "" || !strings.Contains(dom, ".") || strings.ContainsAny(local, " \"") || strings.ContainsAny(dom, "=[]") {
		return ""
	}
	out := strings.ToLower(s.Prefix) + "new." + local + "=" + dom
	if s.As != "" {
		out += "=" + strings.ToLower(s.As)
	}
	return out + "@" + strings.ToLower(s.Domain)
}

func (p *page) img(n *html.Node, st style) {
	for _, a := range n.Attr {
		if loads[a.Key] {
			p.c.rep.Remote++
		}
	}
	src := strings.TrimSpace(attr(n, "src"))
	alt, _, _ := visible(attr(n, "alt"))
	if len(alt) > 300 {
		alt = strings.ToValidUTF8(alt[:300], "")
	}
	w, h := size(attr(n, "width"), st["width"]), size(attr(n, "height"), st["height"])
	low := strings.ToLower(src)
	switch {
	case strings.HasPrefix(low, "cid:"):
		id := src[4:]
		if contentID("<"+id+">") == "" {
			return
		}
		src = "cid:" + id
	case strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "//"):
		tiny := w >= 0 && w <= 3 || h >= 0 && h <= 3
		u, err := url.Parse(src)
		if tiny || err != nil || u.Host == "" || !p.c.opt.KeepRemoteImages {
			p.c.rep.Remote++
			if !tiny && strings.TrimSpace(alt) != "" {
				p.b.WriteString(html.EscapeString("[picture: " + strings.TrimSpace(alt) + "]"))
			}
			return
		}
		u.User = nil
		src = u.String()
	default: // data: pictures can draw a fake sign-in form over the mail
		if src != "" {
			p.c.rep.Active++
		}
		if strings.TrimSpace(alt) != "" {
			p.b.WriteString(html.EscapeString("[picture: " + strings.TrimSpace(alt) + "]"))
		}
		return
	}
	p.b.WriteString(`<img src="` + html.EscapeString(src) + `" alt="` + html.EscapeString(alt) + `"`)
	if w > 0 && w <= 4000 {
		p.b.WriteString(` width="` + strconv.Itoa(w) + `"`)
	}
	if h > 0 && h <= 8000 {
		p.b.WriteString(` height="` + strconv.Itoa(h) + `"`)
	}
	delete(st, "width")
	delete(st, "height")
	if dropsStyle(attr(n, "style"), st) {
		p.c.rep.Changed++
	}
	if s := st.write(); s != "" {
		p.b.WriteString(` style="` + html.EscapeString(s) + `"`)
	}
	p.b.WriteString(">")
}

// plainAttr keeps attributes that only change how text looks. There is no
// id, class or name, so nothing in the mail can point at the mail app's own
// buttons.
func plainAttr(el atom.Atom, k, v string) (string, bool) {
	v = strings.TrimSpace(v)
	switch k {
	case "align", "valign":
		v = strings.ToLower(v)
		switch v {
		case "left", "right", "center", "justify", "top", "middle", "bottom", "baseline":
			return v, true
		}
	case "dir":
		v = strings.ToLower(v)
		return v, v == "ltr" || v == "rtl" || v == "auto"
	case "width", "height", "border", "cellpadding", "cellspacing", "size", "start":
		return v, dimension(v)
	case "colspan", "rowspan", "span":
		n, err := strconv.Atoi(v)
		return v, err == nil && n >= 1 && n <= 200
	case "bgcolor", "color":
		c := colour(v)
		return c, c != ""
	case "face":
		return v, fontList(v)
	case "lang":
		return v, token(v)
	case "type":
		return v, (el == atom.Ol || el == atom.Ul || el == atom.Li) && len(v) < 8 && token(v)
	}
	return "", false
}

func dimension(v string) bool {
	v = strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(v), "px"), "%")
	n, err := strconv.ParseFloat(v, 64)
	return err == nil && n >= 0 && n <= 4000 && len(v) < 10
}

// size is a pixel size, or -1 when none is given.
func size(vals ...string) int {
	for _, v := range vals {
		v = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(v)), "px")
		if n, err := strconv.ParseFloat(v, 64); err == nil && n >= 0 && n < 1e6 {
			return int(n)
		}
	}
	return -1
}

func attr(n *html.Node, k string) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == k {
			return a.Val
		}
	}
	return ""
}

// textOf collects at most limit bytes of the words inside n.
func textOf(n *html.Node, limit int) string {
	var b strings.Builder
	var walk func(*html.Node, int)
	walk = func(n *html.Node, d int) {
		if b.Len() > limit || d > maxHTMLDepth {
			return
		}
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for k := n.FirstChild; k != nil; k = k.NextSibling {
			walk(k, d+1)
		}
	}
	walk(n, 0)
	s := b.String()
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return s
}

// hostForm writes a host name the way a browser reads it: compatibility
// characters such as fullwidth letters folded (NFKC) and the dots UTS #46
// maps to a full stop turned into one, in lower case.
func hostForm(s string) string {
	return strings.ToLower(dots.Replace(norm.NFKC.String(s)))
}

var dots = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

// namedSite is the web address a link's text claims, or "". Text that
// starts with an address and goes on with words claims it as well.
func namedSite(s string) string {
	s, _, _ = visible(s)
	if f := strings.Fields(hostForm(s)); len(f) > 0 {
		s = f[0]
	} else {
		return ""
	}
	if strings.Contains(s, "@") || utf8.RuneCountInString(s) > 200 {
		return ""
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	s, _, _ = strings.Cut(s, "/")
	s, _, _ = strings.Cut(s, "?")
	s, _, _ = strings.Cut(s, ":")
	s = strings.Trim(s, ".")
	i := strings.LastIndexByte(s, '.')
	if i < 1 || len(s)-i < 3 {
		return ""
	}
	for _, r := range s[i+1:] {
		if r < 'a' || r > 'z' {
			return ""
		}
	}
	return s
}

// sameSite is generous: a link that stays in the family of the name it shows
// is not worth a warning.
func sameSite(said, host string) bool {
	said, host = strings.TrimPrefix(said, "www."), strings.TrimPrefix(host, "www.")
	return said == host || strings.HasSuffix(host, "."+said) || strings.HasSuffix(said, "."+host)
}

// embedded says that an attached page lost its scripts, forms or embedded
// content. A browser would have run them. Mail apps never do, so in the mail
// itself nothing is lost and nobody has to be told. Many ordinary newsletters
// have a search box.
func (p *page) embedded() {
	if p.name != "message" {
		p.c.rep.note(Cleaned, p.name, "it had scripts, forms or embedded content")
	}
}
