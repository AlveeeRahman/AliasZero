package shield

import (
	"bufio"
	"bytes"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/textproto"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
)

// Addresses changes the addresses a mail app would send an answer to, and
// nothing else, so an answer goes through the relay also when the shield
// does not rebuild the mail. In an invitation the organizer gets st.Reply and
// other people their start address, as in calendar. A mail link in an HTML
// text goes to the start address, as in mailLink. It returns how many
// addresses it changed. Parts without one keep every byte. A signed part
// that changes goes on without its signature, which can't fit it any more.
// Encrypted parts are left alone. On an error the mail comes back as it was.
func Addresses(h textproto.MIMEHeader, body []byte, st *Start) (textproto.MIMEHeader, []byte, int, error) {
	n := 0
	e := &editor{unsign: true,
		line: func(l string) (string, bool) {
			out, keep, changed := st.calendarLine(l)
			n += changed
			return out, keep
		},
		page: func(b []byte) []byte {
			out, changed := st.pageLinks(b, 0)
			n += changed
			return out
		}}
	nh, nb, err := e.run(h, body)
	if err != nil {
		return h, body, 0, err
	}
	return nh, nb, n, nil
}

// EditText runs line on every line of a calendar part, unfolded, and text on
// every other text part, both decoded to UTF-8 or a charset that holds ASCII
// as it is. Parts neither one changes keep every byte. Signed and encrypted
// parts are left alone. On an error the mail comes back as it was.
func EditText(h textproto.MIMEHeader, body []byte, line func(string) string, text func([]byte) []byte) (textproto.MIMEHeader, []byte, error) {
	e := &editor{plain: true, page: text, line: func(l string) (string, bool) { return line(l), true }}
	return e.run(h, body)
}

// Limits for the editor. A part past them stays as it came.
const (
	editDepth = 20   // as deep as the relay reads a mail
	editParts = 1000 // relay.MaxParts
)

// editor changes text inside a mail and leaves everything around it alone.
type editor struct {
	line   func(string) (string, bool) // one calendar line, and whether it stays
	page   func([]byte) []byte         // one HTML text, or any text with plain
	plain  bool                        // page also gets text that is not HTML
	unsign bool                        // a signed part may change and lose its signature
	parts  int
	total  int
}

func (e *editor) run(h textproto.MIMEHeader, body []byte) (nh textproto.MIMEHeader, nb []byte, err error) {
	// The mail is a stranger's and this runs in the relay itself, so a
	// mistake here must not stop the mail or the relay.
	defer func() {
		if p := recover(); p != nil {
			nh, nb, err = h, body, fmt.Errorf("the addresses in a mail could not be read: %v", p)
		}
	}()
	if nh, nb, ok := e.part(h, body, 0); ok {
		return nh, nb, nil
	}
	return h, body, nil
}

// part edits one part. ok is false when nothing in it changed. The new
// header holds every content field the part has now.
func (e *editor) part(h textproto.MIMEHeader, body []byte, depth int) (textproto.MIMEHeader, []byte, bool) {
	e.parts++
	if depth > editDepth || e.parts > editParts {
		return h, body, false
	}
	ct := h.Get("Content-Type")
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil && ct != "" {
		// Broken parameters: mail apps still go by the type.
		mt, _, _ = strings.Cut(ct, ";")
		mt, params = strings.ToLower(strings.TrimSpace(mt)), map[string]string{}
	}
	if ct == "" {
		mt = "text/plain" // RFC 2045 section 5.2
	}
	switch {
	case mt == "multipart/encrypted":
		return h, body, false
	case mt == "multipart/signed":
		if !e.unsign {
			return h, body, false
		}
		out, ok := e.multipart(params["boundary"], body, depth)
		if !ok {
			return h, body, false
		}
		// The signed part is the first (RFC 1847 section 2.1).
		k := split(params["boundary"], out)[0]
		_, kh, kb := splitHead(out[k[0]:k[1]])
		return contentOf(kh), kb, true
	case strings.HasPrefix(mt, "multipart/"):
		out, ok := e.multipart(params["boundary"], body, depth)
		return h, out, ok
	}
	cte := h.Get("Content-Transfer-Encoding")
	raw, err := decode(cte, body)
	if err != nil {
		return h, body, false
	}
	if e.total += len(raw); e.total > maxTotal {
		return h, body, false
	}
	name := partName(h, params)
	disp, _, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	var out []byte
	switch {
	case mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime":
		// Signed content inside CMS (RFC 8551 section 3.5.2) can be read by
		// anyone. The changed copy goes on without the signature.
		kind, inner := parseCMS(raw)
		if kind != cmsSigned || !e.unsign {
			return h, body, false
		}
		ih, ib, ok := entity(inner)
		if !ok {
			return h, body, false
		}
		if ih, ib, ok = e.part(ih, ib, depth+1); !ok {
			return h, body, false
		}
		return contentOf(ih), ib, true
	case mt == "message/rfc822" || mt == "message/global":
		var ok bool
		if out, ok = e.entity(raw, depth); !ok {
			return h, body, false
		}
	case mt == "text/calendar" || mt == "application/ics" || ending(name) == "ics" || startsCalendar(raw):
		out = inCharset(raw, params["charset"], func(b []byte) []byte { return editCalendar(b, e.line) })
	case disp != "attachment" && (mt == "text/html" || mt == "application/xhtml+xml") || e.plain && strings.HasPrefix(mt, "text/"):
		out = inCharset(raw, params["charset"], e.page)
	default:
		return h, body, false
	}
	if bytes.Equal(out, raw) {
		return h, body, false
	}
	switch c := strings.ToLower(strings.TrimSpace(cte)); {
	case c == "base64":
		return h, encode64(out), true
	case c == "quoted-printable":
		return h, encodeQP(out), true
	case longestLine(out) <= 990 || longestLine(raw) >= longestLine(out):
		return h, out, true
	case mt == "message/rfc822" || mt == "message/global":
		return h, out, true // RFC 2046 section 5.2.1 allows no encoding here
	}
	// A line may not pass 998 bytes (RFC 5322 section 2.1.1).
	nh := textproto.MIMEHeader{}
	for k, v := range h {
		nh[k] = v
	}
	nh.Set("Content-Transfer-Encoding", "quoted-printable")
	return nh, encodeQP(out), true
}

// multipart edits the parts between the boundaries and leaves the bytes
// around them as they came.
func (e *editor) multipart(boundary string, body []byte, depth int) ([]byte, bool) {
	var out bytes.Buffer
	at, changed := 0, false
	for _, k := range split(boundary, body) {
		if b, ok := e.entity(body[k[0]:k[1]], depth); ok {
			out.Write(body[at:k[0]])
			out.Write(b)
			at, changed = k[1], true
		}
	}
	if !changed {
		return body, false
	}
	out.Write(body[at:])
	return out.Bytes(), true
}

// entity edits a header with a body: a part or an attached mail.
func (e *editor) entity(b []byte, depth int) ([]byte, bool) {
	head, h, body := splitHead(b)
	nh, nb, ok := e.part(h, body, depth+1)
	if !ok {
		return b, false
	}
	if !sameContent(h, nh) {
		head = withContent(head, nh)
	}
	return append(append([]byte{}, head...), nb...), true
}

// split finds the parts of a multipart body: from the line after a boundary
// line up to the line break before the next one (RFC 2046 section 5.1.1).
func split(boundary string, body []byte) [][2]int {
	var parts [][2]int
	if boundary == "" {
		return nil
	}
	mark := []byte("--" + boundary)
	start := -1
	for i := 0; i < len(body); {
		end := len(body)
		if n := bytes.IndexByte(body[i:], '\n'); n >= 0 {
			end = i + n + 1
		}
		if rest, ok := bytes.CutPrefix(body[i:end], mark); ok {
			last := bytes.HasPrefix(rest, []byte("--"))
			if last {
				rest = rest[2:]
			}
			if len(bytes.TrimSpace(rest)) == 0 {
				if start >= 0 {
					stop := i
					if stop > start && body[stop-1] == '\n' {
						stop--
						if stop > start && body[stop-1] == '\r' {
							stop--
						}
					}
					parts = append(parts, [2]int{start, max(start, stop)})
				}
				if start = end; last || len(parts) >= editParts {
					return parts
				}
			}
		}
		i = end
	}
	if start >= 0 && start < len(body) {
		parts = append(parts, [2]int{start, len(body)}) // no end marker, as some real mail has it
	}
	return parts
}

// splitHead cuts a header with its blank line off b, and reads it. A field
// that can't be read is left out of the map and stays in the bytes.
func splitHead(b []byte) (head []byte, h textproto.MIMEHeader, body []byte) {
	h = textproto.MIMEHeader{}
	field := ""
	add := func() {
		if k, v, ok := strings.Cut(field, ":"); ok && k != "" && !strings.ContainsAny(k, " \t") {
			h.Add(k, strings.TrimSpace(v))
		}
		field = ""
	}
	i := 0
	for i < len(b) {
		end := len(b)
		if n := bytes.IndexByte(b[i:], '\n'); n >= 0 {
			end = i + n + 1
		}
		l := strings.TrimRight(string(b[i:end]), "\r\n")
		i = end
		if l == "" {
			break
		}
		if l[0] == ' ' || l[0] == '\t' {
			field += " " + strings.TrimSpace(l)
			continue
		}
		add()
		field = l
	}
	add()
	return b[:i], h, b[i:]
}

func contentOf(h textproto.MIMEHeader) textproto.MIMEHeader {
	out := textproto.MIMEHeader{}
	for k, v := range h {
		if strings.HasPrefix(strings.ToLower(k), "content-") {
			out[k] = v
		}
	}
	return out
}

func sameContent(a, b textproto.MIMEHeader) bool {
	a, b = contentOf(a), contentOf(b)
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if strings.Join(v, "\n") != strings.Join(b[k], "\n") {
			return false
		}
	}
	return true
}

// withContent puts the content fields of h in place of those in head.
func withContent(head []byte, h textproto.MIMEHeader) []byte {
	var out bytes.Buffer
	skip := false
	for _, l := range bytes.SplitAfter(head, []byte("\n")) {
		t := bytes.TrimRight(l, "\r\n")
		if len(t) == 0 {
			continue
		}
		if t[0] != ' ' && t[0] != '\t' {
			skip = len(t) >= 8 && bytes.EqualFold(t[:8], []byte("content-"))
		}
		if !skip {
			out.Write(l)
		}
	}
	w := bufio.NewWriter(&out)
	for _, k := range []string{"Content-Type", "Content-Transfer-Encoding", "Content-Disposition", "Content-Id", "Content-Description", "Content-Language", "Content-Location"} {
		if v := h.Get(k); v != "" {
			_, _ = w.WriteString(k + ": " + strings.Map(noBreaks, v) + "\r\n")
		}
	}
	_, _ = w.WriteString("\r\n")
	_ = w.Flush()
	return out.Bytes()
}

func encodeQP(b []byte) []byte {
	var o bytes.Buffer
	w := quotedprintable.NewWriter(&o)
	_, _ = w.Write(b)
	_ = w.Close()
	return o.Bytes()
}

func longestLine(b []byte) int {
	n := 0
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			return max(n, len(b))
		}
		n, b = max(n, i), b[i+1:]
	}
	return n
}

// inCharset runs f on text whose ASCII characters are single bytes, and
// writes the text back in the charset it came in.
func inCharset(b []byte, label string, f func([]byte) []byte) []byte {
	low := strings.ToLower(strings.TrimSpace(label))
	switch {
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		low = "utf-16le"
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		low = "utf-16be"
	case !strings.HasPrefix(low, "utf-16") && !strings.HasPrefix(low, "iso-2022"):
		return f(b)
	}
	enc, _ := charset.Lookup(low)
	if enc == nil {
		return b
	}
	u, err := enc.NewDecoder().Bytes(b)
	if err != nil {
		return b
	}
	n := f(u)
	if bytes.Equal(n, u) {
		return b
	}
	if n, err = enc.NewEncoder().Bytes(n); err != nil {
		return b
	}
	return n
}

func startsCalendar(b []byte) bool {
	b = bytes.TrimPrefix(b[:min(len(b), 64)], []byte("\xEF\xBB\xBF"))
	b = bytes.TrimLeft(b, " \t\r\n")
	return len(b) >= 15 && bytes.EqualFold(b[:15], []byte("BEGIN:VCALENDAR"))
}

// editCalendar runs line on each unfolded content line (RFC 5545 section
// 3.1). Lines it does not change keep their bytes and their folds.
func editCalendar(b []byte, line func(string) (string, bool)) []byte {
	var out bytes.Buffer
	out.Grow(len(b) + 256)
	next := func(i int) (text, end int) { // where the line's text and the line end
		n := bytes.IndexAny(b[i:], "\r\n")
		if n < 0 {
			return len(b), len(b)
		}
		if n += i; b[n] == '\r' && n+1 < len(b) && b[n+1] == '\n' {
			return n, n + 2
		}
		return n, n + 1
	}
	for i := 0; i < len(b); {
		text, end := next(i)
		l := append([]byte{}, b[i:text]...)
		nl := string(b[text:end])
		for end < len(b) && (b[end] == ' ' || b[end] == '\t') {
			var t int
			from := end + 1
			t, end = next(from)
			l = append(l, b[from:t]...)
			if s := string(b[t:end]); s != "" {
				nl = s
			}
		}
		was := string(l)
		now, keep := line(was)
		switch {
		case keep && now == was:
			out.Write(b[i:end])
		case keep:
			brk := nl
			if brk == "" {
				brk = "\r\n"
			}
			for len(now) > 74 {
				cut := 74
				for cut > 0 && !utf8.RuneStart(now[cut]) {
					cut--
				}
				if cut == 0 {
					cut = 74
				}
				out.WriteString(now[:cut] + brk + " ")
				now = now[cut:]
			}
			out.WriteString(now + nl)
		}
		i = end
	}
	return out.Bytes()
}

// calendarLine is calAddresses for a calendar that is not rebuilt: only the
// addresses change. keep is false for a line whose address can't be made
// safe, which calendar leaves out too.
func (s *Start) calendarLine(l string) (out string, keep bool, changed int) {
	name := strings.ToUpper(strings.TrimSpace(l))
	if i := strings.IndexAny(name, ":;"); i >= 0 {
		name = name[:i]
	}
	people := name == "ORGANIZER" || name == "ATTENDEE"
	if !people {
		if !strings.Contains(strings.ToUpper(l), "MAILTO") {
			return l, true, 0
		}
		if name == "X-ALT-DESC" { // the HTML copy of the text, which Outlook shows
			b, n := s.pageLinks([]byte(l), 0)
			return string(b), true, n
		}
		_, params, value, ok := calLine(l)
		if !ok {
			return l, true, 0
		}
		// Text that only mentions a mail link is not an address.
		if v := urlPrep(value); !strings.HasPrefix(name, "X-") || len(v) < 7 || !strings.EqualFold(v[:7], "mailto:") {
			named := false
			for _, p := range params {
				named = named || !strings.EqualFold(p.name, "CN") && strings.Contains(strings.ToUpper(strings.Join(p.vals, ",")), "MAILTO")
			}
			if !named || strings.Contains(strings.ToUpper(value), "MAILTO") {
				return l, true, 0
			}
		}
	}
	c := &cleaner{opt: Options{Start: s}, rep: &Report{}, onlyAddresses: true}
	n, _, ok := c.calAddresses(l, name)
	if !ok {
		return "", false, 1
	}
	if c.rep.Changed == 0 {
		return l, true, 0
	}
	return n, true, 1
}

// linkAttrs are the attributes a click or a form sends mail with.
var linkAttrs = set("href xlink:href action formaction")

// pageLinks gives every mail link of an HTML text its start address and
// leaves every other byte alone. Outlook reads the pages inside conditional
// comments, so links there change too.
func (s *Start) pageLinks(b []byte, depth int) ([]byte, int) {
	if !bytes.Contains(bytes.ToLower(b), []byte("ma")) && !bytes.Contains(b, []byte("&")) {
		return b, 0
	}
	var out bytes.Buffer
	n := 0
	z := html.NewTokenizer(bytes.NewReader(b))
	for {
		tt := z.Next()
		raw := z.Raw()
		switch tt {
		case html.ErrorToken:
			out.Write(raw)
			if n == 0 || out.Len() == 0 {
				return b, 0
			}
			return out.Bytes(), n
		case html.StartTagToken, html.SelfClosingTagToken:
			// The tokenizer reuses its buffer, so raw is written first.
			t, k := s.tagLinks(raw)
			out.Write(t)
			n += k
			tag, _ := z.TagName()
			switch string(tag) {
			case "noscript", "noembed", "noframes":
				z.NextIsNotRawText() // mail apps run no scripts, so they show this
			}
		case html.CommentToken:
			if inner, ok := bytes.CutPrefix(raw, []byte("<!--[if")); ok && depth == 0 {
				t, k := s.pageLinks(inner, depth+1)
				out.WriteString("<!--[if")
				out.Write(t)
				n += k
				continue
			}
			out.Write(raw)
		default:
			out.Write(raw)
		}
	}
}

// tagLinks is pageLinks for one start tag, read as the WHATWG HTML Standard
// reads attributes (section 13.2.5.32 and on).
func (s *Start) tagLinks(raw []byte) ([]byte, int) {
	space := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }
	var out []byte
	at, n := 0, 0
	i := 1
	for i < len(raw) && !space(raw[i]) && raw[i] != '/' && raw[i] != '>' {
		i++
	}
	for i < len(raw) {
		for i < len(raw) && (space(raw[i]) || raw[i] == '/') {
			i++
		}
		if i >= len(raw) || raw[i] == '>' {
			break
		}
		start := i
		for i++; i < len(raw) && !space(raw[i]) && raw[i] != '/' && raw[i] != '>' && raw[i] != '='; {
			i++
		}
		key := strings.ToLower(string(raw[start:i]))
		for i < len(raw) && space(raw[i]) {
			i++
		}
		if i >= len(raw) || raw[i] != '=' {
			continue
		}
		for i++; i < len(raw) && space(raw[i]); {
			i++
		}
		from, vs, ve := i, i, i
		if i < len(raw) && (raw[i] == '"' || raw[i] == '\'') {
			end := bytes.IndexByte(raw[i+1:], raw[i])
			if end < 0 {
				break
			}
			vs, ve = i+1, i+1+end
			i = ve + 1
		} else {
			for i < len(raw) && !space(raw[i]) && raw[i] != '>' {
				i++
			}
			ve = i
		}
		if !linkAttrs[key] {
			continue
		}
		v, changed := s.link(html.UnescapeString(string(raw[vs:ve])))
		if !changed {
			continue
		}
		out = append(out, raw[at:from]...)
		out = append(out, `"`+html.EscapeString(v)+`"`...)
		at = i
		n++
	}
	if n == 0 {
		return raw, 0
	}
	return append(out, raw[at:]...), n
}

// link is the new target of a mail link, "" for one that can't be one start
// address. Links that name nobody, or only a support address, stay.
func (s *Start) link(v string) (string, bool) {
	t := urlPrep(v)
	if len(t) < 7 || !strings.EqualFold(t[:7], "mailto:") {
		return v, false
	}
	if all, err := url.PathUnescape(t); err == nil && !strings.Contains(all, "@") {
		return v, false // a share link: the owner fills in the address
	}
	c := &cleaner{opt: Options{Start: s}, rep: &Report{}}
	out, _ := c.mailText(v)
	if out != "" && c.rep.Changed == 0 {
		return v, false
	}
	return out, true
}
