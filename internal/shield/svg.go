package shield

import (
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
)

var svgEl = set(`svg g path rect circle ellipse line polyline polygon text tspan textPath defs linearGradient radialGradient stop clipPath mask title desc use symbol pattern marker
	switch filter feGaussianBlur feOffset feBlend feColorMatrix feComposite feFlood feMerge feMergeNode feMorphology feTurbulence feDropShadow`)

// svgActs are the elements worth telling the reader about.
var svgActs = set("script foreignobject image iframe object embed audio video handler listener set animate html body")

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// svg writes a picture again from drawing elements only. Scripts, event
// handlers, styles, links, embedded pages and pictures from elsewhere are not
// on the list. It returns how many of those it left out.
func svg(s string) (string, int, error) {
	d := xml.NewDecoder(strings.NewReader(s))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // already UTF-8
	var b strings.Builder
	var open []string
	active, skip, n := 0, 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, err
		}
		if n++; n > 400_000 || len(open)+skip > 200 {
			return "", 0, errors.New("too large")
		}
		switch t := t.(type) {
		case xml.StartElement:
			name := t.Name.Local
			if skip > 0 {
				skip++
				continue
			}
			ns := t.Name.Space
			drawn := ns == "" || ns == "http://www.w3.org/2000/svg"
			if name == "a" && drawn && len(open) > 0 {
				name = "g" // a link around a drawing: the drawing stays
			}
			if !svgEl[name] || !drawn {
				skip = 1
				if svgActs[strings.ToLower(name)] {
					active++
				}
				continue
			}
			if len(open) == 0 && name != "svg" {
				return "", 0, errors.New("not an SVG picture")
			}
			b.WriteString("<" + name)
			if len(open) == 0 {
				b.WriteString(` xmlns="http://www.w3.org/2000/svg"`)
			}
			for _, a := range t.Attr {
				k, v := a.Name.Local, strings.TrimSpace(a.Value)
				if k == "xmlns" || a.Name.Space == "xmlns" {
					continue
				}
				if strings.HasPrefix(strings.ToLower(k), "on") {
					active++
					continue
				}
				if k == "href" {
					if t.Name.Local == "a" {
						if low := strings.ToLower(v); strings.HasPrefix(low, "http") || strings.HasPrefix(low, "#") {
							continue
						}
					}
					if name != "use" && !strings.HasSuffix(name, "Gradient") && name != "textPath" && name != "pattern" || !ref(v) {
						active++
						continue
					}
				} else if a.Name.Space != "" {
					continue
				}
				if k == "style" {
					for p, v := range parseStyle(v) {
						if svgProp(p) && svgValue(v) {
							b.WriteString(" " + p + `="` + esc(v) + `"`)
						}
					}
					continue
				}
				if !name1(k) || !svgValue(v) {
					continue
				}
				b.WriteString(" " + k + `="` + esc(v) + `"`)
			}
			b.WriteString(">")
			open = append(open, name)
		case xml.EndElement:
			if skip > 0 {
				skip--
				continue
			}
			if len(open) == 0 {
				return "", 0, errors.New("broken")
			}
			b.WriteString("</" + open[len(open)-1] + ">")
			open = open[:len(open)-1]
		case xml.CharData:
			if skip == 0 && len(open) > 0 {
				v, _, _ := visible(string(t))
				b.WriteString(esc(v))
			}
		}
	}
	if b.Len() == 0 || len(open) > 0 {
		return "", 0, errors.New("not an SVG picture")
	}
	return b.String(), active, nil
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// ref is a link to something inside the same picture.
func ref(v string) bool { return len(v) > 1 && len(v) < 200 && v[0] == '#' && svgValue(v[1:]) }

func svgValue(v string) bool {
	low := strings.ToLower(v)
	if strings.ContainsAny(v, "\\<>") || strings.Contains(low, "javascript:") || strings.Contains(low, "data:") || strings.Contains(low, "://") ||
		strings.Contains(low, "@import") || strings.Contains(low, "expression") {
		return false
	}
	for rest := low; ; {
		i := strings.Index(rest, "url(")
		if i < 0 {
			return true
		}
		rest = strings.TrimLeft(rest[i+4:], ` '"`)
		if !strings.HasPrefix(rest, "#") {
			return false
		}
	}
}

func svgProp(p string) bool {
	return strings.HasPrefix(p, "fill") || strings.HasPrefix(p, "stroke") || strings.HasPrefix(p, "font") || strings.HasPrefix(p, "stop") ||
		strings.HasPrefix(p, "text") || p == "opacity" || p == "clip-path" || p == "clip-rule" || p == "mask" || p == "color" || p == "display" || p == "visibility"
}

func name1(k string) bool {
	if k == "" || len(k) > 40 {
		return false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// calendar keeps an invitation answerable and leaves out what acts by itself
// or loads a file: alarms that do more than show a line of text, attachments
// and the HTML copy of the text. With Options.Start, every address a mail app
// would send the owner's answer to (RFC 5546) goes through the relay: the
// organizer, and anyone it names as sending for the organizer, gets the
// conversation's reply address, other people the start address, as a mail
// link does. The answer then leaves from the support address.
func (c *cleaner) calendar(s string) (string, int) {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\n ", ""), "\n\t", "") // RFC 5545 section 3.1
	var b strings.Builder
	active := 0
	var alarm []string // the lines of the reminder being read, nil outside one
	bad := false       // the reminder is not one that can stay
	if strings.Contains(strings.ToUpper(s), "ACTION:PROCEDURE") {
		active++ // a program to run (RFC 2445, removed in RFC 5545)
	}
	write := func(l string) {
		for len(l) > 74 { // fold again
			cut := 74
			for cut > 0 && l[cut]&0xC0 == 0x80 {
				cut--
			}
			b.WriteString(l[:cut] + "\n ")
			l = l[cut:]
		}
		b.WriteString(l + "\n")
	}
	for _, l := range strings.Split(s, "\n") {
		up := strings.ToUpper(strings.TrimSpace(l))
		name := up
		if i := strings.IndexAny(up, ":;"); i >= 0 {
			name = up[:i]
		}
		switch {
		case up == "":
			continue
		case up == "BEGIN:VALARM" && alarm != nil:
			bad = true // RFC 5545 has no reminder inside a reminder
			continue
		case up == "BEGIN:VALARM":
			alarm, bad = []string{}, false
			continue
		case up == "END:VALARM" && alarm == nil:
			continue
		case alarm != nil && strings.HasPrefix(up, "END:") && up != "END:VALARM":
			// The reminder never ended: it goes, and what holds it goes on.
			active++
			alarm = nil
			write(l)
			continue
		case up == "END:VALARM":
			if kept, ok := shownAlarm(alarm); ok && !bad {
				write("BEGIN:VALARM")
				for _, k := range kept {
					write(k)
				}
				write("END:VALARM")
			} else {
				active++
			}
			alarm = nil
			continue
		case alarm != nil:
			if len(alarm) < 50 {
				alarm = append(alarm, l)
			}
			continue
		case name == "ATTACH" || name == "IMAGE" || name == "STYLED-DESCRIPTION" || name == "STRUCTURED-DATA":
			active++
			continue
		case name == "X-ALT-DESC":
			continue
		case (name == "URL" || name == "CONFERENCE" || name == "SOURCE") && !strings.Contains(up, "HTTP://") && !strings.Contains(up, "HTTPS://"):
			active++
			continue
		}
		l, n, ok := c.calAddresses(l, name)
		active += n
		if ok {
			write(l)
		}
	}
	return b.String(), active
}

// shownAlarm keeps a reminder that only shows its text (RFC 5545 section
// 3.6.6, ACTION:DISPLAY) and has nothing that loads, plays or sends.
func shownAlarm(lines []string) ([]string, bool) {
	display := false
	for _, l := range lines {
		up := strings.ToUpper(strings.TrimSpace(l))
		name := up
		if i := strings.IndexAny(up, ":;"); i >= 0 {
			name = up[:i]
		}
		switch name {
		case "ACTION":
			display = up == "ACTION:DISPLAY"
		case "TRIGGER", "DESCRIPTION", "SUMMARY", "REPEAT", "DURATION", "UID", "X-WR-ALARMUID", "ACKNOWLEDGED", "RELATED-TO", "X-APPLE-DEFAULT-ALARM":
			if strings.Contains(up, "ALTREP") {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return lines, display
}

// calParam is one parameter of a content line: its name and its values as
// written, quotes included.
type calParam struct {
	name string
	vals []string
}

// calLine reads a content line: name *(";" param) ":" value, where a
// parameter value may be a quoted string with ":" or ";" in it (RFC 5545
// section 3.1). ok is false for a line that does not read so.
func calLine(l string) (name string, params []calParam, value string, ok bool) {
	i := strings.IndexAny(l, ";:")
	if i <= 0 {
		return "", nil, "", false
	}
	name = l[:i]
	for l[i] == ';' {
		i++
		eq := strings.IndexByte(l[i:], '=')
		if eq <= 0 || strings.ContainsAny(l[i:i+eq], ";:\"") {
			return "", nil, "", false
		}
		p := calParam{name: l[i : i+eq]}
		i += eq + 1
		for {
			start := i
			if i < len(l) && l[i] == '"' {
				end := strings.IndexByte(l[i+1:], '"')
				if end < 0 {
					return "", nil, "", false
				}
				i += end + 2
			} else {
				for i < len(l) && !strings.ContainsRune(";:,\"", rune(l[i])) {
					i++
				}
			}
			if len(p.vals) >= 50 {
				return "", nil, "", false
			}
			p.vals = append(p.vals, l[start:i])
			if i >= len(l) {
				return "", nil, "", false
			}
			if l[i] != ',' {
				break
			}
			i++
		}
		params = append(params, p)
		if l[i] != ';' && l[i] != ':' {
			return "", nil, "", false
		}
	}
	return name, params, l[i+1:], true
}

// calAddresses writes the addresses of one content line again for
// Options.Start. It returns the line, how many things that act were left
// out of it, and ok false when the line itself is left out: an attendee
// address that can't be one start address. A remote alternative text
// (ALTREP, RFC 5545 section 3.2.1), which a calendar app may load, goes.
func (c *cleaner) calAddresses(l, name string) (string, int, bool) {
	up := strings.ToUpper(l)
	if !strings.Contains(up, "MAILTO") && !strings.Contains(up, "ALTREP") && (name != "ORGANIZER" && name != "ATTENDEE" || c.opt.Start == nil) {
		return l, 0, true
	}
	n, params, value, ok := calLine(l)
	if !ok {
		if name == "ORGANIZER" || name == "ATTENDEE" || strings.Contains(up, "MAILTO") {
			c.rep.Changed++
			return "", 0, false // an address nobody can read the same way twice
		}
		return l, 0, true
	}
	st := c.opt.Start
	organizer := name == "ORGANIZER" || strings.HasPrefix(name, "X-")
	// to is where an answer to addr may go, or "" when it can't go anywhere.
	to := func(v string, owner bool) string {
		if st == nil {
			return v
		}
		t := urlPrep(v)
		if len(t) < 7 || !strings.EqualFold(t[:7], "mailto:") {
			return v
		}
		if addr, err := url.PathUnescape(t[7:]); err == nil && st.ours(addr) && !strings.ContainsAny(addr, ",?") {
			return v
		}
		c.rep.Changed++
		if owner && st.Reply != "" {
			return "mailto:" + st.Reply
		}
		out, mail := c.mailText(t)
		if !mail || out == "" {
			return ""
		}
		if i := strings.IndexByte(out, '?'); i >= 0 {
			out = out[:i]
		}
		return out
	}
	active := 0
	var b strings.Builder
	b.WriteString(n)
	for _, p := range params {
		pn := strings.ToUpper(p.name)
		if pn == "ALTREP" && !c.onlyAddresses {
			active++
			continue
		}
		var vals []string
		for _, v := range p.vals {
			q := strings.Trim(v, `"`)
			if pn == "EMAIL" && st != nil && strings.Contains(q, "@") {
				// The address itself, without mailto (RFC 7986 section 6.2).
				// Apple writes it beside a value that is no address.
				n := strings.TrimPrefix(to("mailto:"+q, organizer), "mailto:")
				if n == "" {
					return "", active, false
				}
				v = strings.Replace(v, q, n, 1)
			} else if pn != "CN" && strings.Contains(strings.ToUpper(q), "MAILTO") {
				q = to(q, organizer || pn == "SENT-BY")
				if q == "" {
					return "", active, false
				}
				v = `"` + q + `"`
			}
			vals = append(vals, v)
		}
		b.WriteString(";" + p.name + "=" + strings.Join(vals, ","))
	}
	v := value
	if name == "ORGANIZER" || name == "ATTENDEE" || strings.HasPrefix(name, "X-") && strings.Contains(strings.ToUpper(v), "MAILTO") {
		if t := urlPrep(v); st != nil && !strings.HasPrefix(strings.ToLower(t), "mailto:") && strings.Contains(t, "@") {
			v = "mailto:" + t // a bare address, which some apps read as one
		}
		if v = to(v, organizer); v == "" {
			return "", active, false
		}
	}
	return b.String() + ":" + v, active, true
}

// vcard leaves out of a contact card what a contacts app loads from the
// internet when the card is imported: a picture, logo, sound or key given
// as a web address (RFC 6350 sections 6.2.4, 6.6.3, 6.7.5 and 6.8.1, and
// VALUE=uri in RFC 2426), and the address it would refresh itself from
// (SOURCE) or read free and busy times from (FBURL). One given in the card
// itself, as data, stays. It returns how many it left out.
func vcard(s string) (string, int) {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\n ", ""), "\n\t", "") // RFC 6350 section 3.2
	var b strings.Builder
	active := 0
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		// The name and parameters end at the first ":" outside quotes. vCard
		// 2.1 allows parameters without a name, such as PHOTO;JPEG, so the
		// parameters are read as text.
		head, value := l, ""
		for i, q := 0, false; i < len(l); i++ {
			if l[i] == '"' {
				q = !q
			} else if l[i] == ':' && !q {
				head, value = l[:i], l[i+1:]
				break
			}
		}
		up := strings.ToUpper(head)
		name := up
		if i := strings.IndexByte(name, ';'); i >= 0 {
			name = name[:i]
		}
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			name = name[i+1:] // a group name, such as item1.PHOTO
		}
		remote := false
		switch strings.TrimSpace(name) {
		case "SOURCE", "FBURL":
			remote = true
		case "PHOTO", "LOGO", "SOUND", "KEY":
			v := strings.ToLower(urlPrep(value))
			byRef := strings.Contains(strings.ReplaceAll(up, " ", ""), "VALUE=UR") // uri, or url in vCard 2.1
			if scheme := uriScheme.FindString(v); scheme != "" && scheme != "data:" || byRef && !strings.HasPrefix(v, "data:") {
				remote = true
			}
		}
		if remote {
			active++
			continue
		}
		for len(l) > 74 { // fold again
			cut := 74
			for cut > 0 && l[cut]&0xC0 == 0x80 {
				cut--
			}
			b.WriteString(l[:cut] + "\r\n ")
			l = l[cut:]
		}
		b.WriteString(l + "\r\n")
	}
	return b.String(), active
}

// uriScheme is the scheme at the start of a URI (RFC 3986 section 3.1).
var uriScheme = regexp.MustCompile(`^[a-z][a-z0-9+.-]*:`)
