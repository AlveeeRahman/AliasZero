package shield

import (
	"encoding/xml"
	"errors"
	"io"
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
// or loads a file: alarms, attachments and the HTML copy of the text.
func calendar(s string) (string, int) {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\n ", ""), "\n\t", "") // RFC 5545 section 3.1
	var b strings.Builder
	active, alarm := 0, false
	if strings.Contains(strings.ToUpper(s), "ACTION:PROCEDURE") {
		active++ // a program to run (RFC 2445, removed in RFC 5545)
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
		case up == "BEGIN:VALARM":
			alarm = true
			continue
		case up == "END:VALARM":
			alarm = false
			continue
		case alarm:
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
	return b.String(), active
}
