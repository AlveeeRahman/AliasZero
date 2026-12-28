package shield

import (
	"math"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

type style map[string]string

// riskyCSS reports a style that loads something, reads the page or moves a
// box out of its place. It is never written again either way. This only
// decides whether a signed mail may keep its signature.
func riskyCSS(s string) bool {
	s = strings.ToLower(s)
	for _, w := range []string{"url", "@import", "image", "\\", "position", "content", "attr(", ":has", "expression", "@font-face", "animation", "/*#"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// parseStyle reads a style attribute. A value with a backslash, a comment, a
// quote that never ends or a function other than a colour is thrown away,
// because sanitizers and browsers disagree on those.
func parseStyle(s string) style {
	st := style{}
	if s == "" || len(s) > 20000 {
		return st
	}
	var decls []string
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
			decls = append(decls, s[start:i])
			start = i + 1
		}
	}
	decls = append(decls, s[start:])
	for _, d := range decls {
		k, v, ok := strings.Cut(d, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		low := strings.ToLower(v)
		if i := strings.Index(low, "!important"); i >= 0 {
			v, low = strings.TrimSpace(v[:i]), strings.TrimSpace(low[:i])
		}
		if v == "" || len(v) > 300 || strings.ContainsAny(v, "\\<>{}@") || strings.Contains(v, "/*") {
			continue
		}
		if k != "font-family" {
			v = low
		}
		st[k] = v
	}
	return st
}

// okStyle are the properties written again. Nothing here can move a box out
// of its place, cover the mail app or load a file.
var okStyle = map[string]func(string) bool{}

func init() {
	for _, k := range []string{"color", "background-color", "border-color", "border-top-color", "border-bottom-color", "border-left-color", "border-right-color"} {
		okStyle[k] = func(v string) bool { return colour(v) != "" }
	}
	for _, k := range []string{"width", "height", "max-width", "min-width", "margin", "margin-top", "margin-right", "margin-bottom", "margin-left", "padding", "padding-top", "padding-right",
		"padding-bottom", "padding-left", "font-size", "line-height", "letter-spacing", "border-radius", "border-width", "border-spacing", "border-top-width", "border-bottom-width"} {
		okStyle[k] = lengths
	}
	for _, k := range []string{"border", "border-top", "border-bottom", "border-left", "border-right"} {
		okStyle[k] = func(v string) bool {
			for _, f := range fields(v) {
				if !lengths(f) && colour(f) == "" && !word(f) {
					return false
				}
			}
			return true
		}
	}
	for _, k := range []string{"font-weight", "font-style", "font-variant", "text-align", "text-decoration", "text-decoration-line", "text-transform", "vertical-align", "white-space",
		"word-break", "word-wrap", "overflow-wrap", "border-style", "border-collapse", "table-layout", "list-style-type", "direction"} {
		okStyle[k] = func(v string) bool {
			for _, f := range fields(v) {
				if !word(f) && !lengths(f) {
					return false
				}
			}
			return true
		}
	}
	okStyle["display"] = func(v string) bool {
		switch v {
		case "block", "inline", "inline-block", "table", "table-row", "table-cell", "inline-table", "list-item":
			return true
		}
		return false
	}
	okStyle["font-family"] = fontList
}

func (s style) write() string {
	if bg := s["background"]; bg != "" && s["background-color"] == "" {
		for _, f := range fields(bg) {
			if c := colour(f); c != "" {
				s["background-color"] = c
			}
		}
	}
	keys := make([]string, 0, len(s))
	for k := range s {
		if f := okStyle[k]; f != nil && f(s[k]) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(';')
		}
		b.WriteString(k + ":" + s[k])
	}
	return b.String()
}

// dropsStyle reports whether the rebuilt style of an element leaves out a
// declaration of raw, its style attribute, or writes another colour. In a
// signed mail that is a change: the original would bring it back.
func dropsStyle(raw string, st style) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	kept := map[string]bool{}
	for _, k := range st.kept() {
		kept[k] = true
	}
	n := 0
	for _, d := range strings.Split(raw, ";") {
		k, v, ok := strings.Cut(d, ":")
		k = strings.ToLower(strings.TrimSpace(k))
		if !ok || k == "" || strings.TrimSpace(v) == "" {
			continue
		}
		n++
		if !kept[k] && !(k == "background" && kept["background-color"]) {
			return true
		}
	}
	return n > len(parseStyle(raw))
}

// kept are the properties write writes.
func (s style) kept() []string {
	var keys []string
	for k := range s {
		if f := okStyle[k]; f != nil && f(s[k]) {
			keys = append(keys, k)
		}
	}
	return keys
}

// fields splits at spaces outside parentheses.
func fields(v string) []string {
	var out []string
	depth, start := 0, -1
	for i := 0; i <= len(v); i++ {
		if i == len(v) || v[i] == ' ' && depth == 0 {
			if start >= 0 {
				out = append(out, v[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
		switch v[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	return out
}

func word(v string) bool {
	if v == "" || len(v) > 30 {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func lengths(v string) bool {
	fs := fields(v)
	for _, f := range fs {
		if f == "auto" || f == "normal" || f == "inherit" || f == "medium" || f == "small" || f == "large" || f == "x-small" || f == "x-large" || f == "smaller" || f == "larger" {
			continue
		}
		n, ok := length(f)
		if !ok || n < 0 || n > 4000 {
			return false
		}
	}
	return len(fs) > 0 && len(fs) <= 4
}

// length reads one CSS length. Relative units count as 16 pixels each, which
// is close enough to tell something hidden from something small.
func length(f string) (float64, bool) {
	unit := 1.0
	for _, u := range []struct {
		s string
		m float64
	}{{"px", 1}, {"pt", 1.33}, {"rem", 16}, {"em", 16}, {"%", 1}, {"in", 96}, {"cm", 38}, {"mm", 3.8}, {"vw", 10}, {"vh", 10}, {"ex", 8}, {"ch", 8}} {
		if t, ok := strings.CutSuffix(f, u.s); ok {
			f, unit = t, u.m
			break
		}
	}
	if f == "" || len(f) > 12 || strings.ContainsAny(f, "xXnNiIpP_eE") {
		return 0, false
	}
	n, err := strconv.ParseFloat(f, 64)
	return n * unit, err == nil
}

func fontList(v string) bool {
	if v == "" || len(v) > 300 {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(` ,-_'"`, c)) {
			return false
		}
	}
	return strings.Count(v, `"`)%2 == 0 && strings.Count(v, `'`)%2 == 0
}

// colour returns a colour that is safe to write, or "".
func colour(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if h, ok := strings.CutPrefix(v, "#"); ok {
		if len(h) != 3 && len(h) != 4 && len(h) != 6 && len(h) != 8 {
			return ""
		}
		for _, c := range h {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return ""
			}
		}
		return v
	}
	if i := strings.IndexByte(v, '('); i > 0 {
		switch v[:i] {
		case "rgb", "rgba", "hsl", "hsla":
		default:
			return ""
		}
		if !strings.HasSuffix(v, ")") || len(v) > 60 {
			return ""
		}
		for _, c := range v[i+1 : len(v)-1] {
			if !(c >= '0' && c <= '9' || strings.ContainsRune(" .,%/", c)) {
				return ""
			}
		}
		return v
	}
	if colourNames[v] {
		return v
	}
	return ""
}

// The names of CSS Color Module Level 4, section 6.1, and the two keywords.
var colourNames = set(`transparent currentcolor inherit aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown burlywood cadetblue
	chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange
	darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick
	floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush lawngreen
	lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey
	lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumspringgreen
	mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise
	palevioletred papayawhip peachpuff peru pink plum powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue
	slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen`)

// rgb gives the red, green, blue and alpha of a colour it understands.
func rgb(v string) ([4]float64, bool) {
	switch v {
	case "white":
		return [4]float64{255, 255, 255, 1}, true
	case "black":
		return [4]float64{0, 0, 0, 1}, true
	case "transparent":
		return [4]float64{0, 0, 0, 0}, true
	}
	if h, ok := strings.CutPrefix(v, "#"); ok {
		if len(h) <= 4 {
			var w strings.Builder
			for _, c := range h {
				w.WriteRune(c)
				w.WriteRune(c)
			}
			h = w.String()
		}
		n, err := strconv.ParseUint(h, 16, 64)
		if err != nil {
			return [4]float64{}, false
		}
		a := 1.0
		if len(h) == 8 {
			a = float64(n&255) / 255
			n >>= 8
		}
		return [4]float64{float64(n >> 16 & 255), float64(n >> 8 & 255), float64(n & 255), a}, true
	}
	if !strings.HasPrefix(v, "rgb") {
		return [4]float64{}, false
	}
	fs := strings.FieldsFunc(v[strings.IndexByte(v, '(')+1:len(v)-1], func(r rune) bool { return r == ',' || r == ' ' || r == '/' })
	if len(fs) < 3 {
		return [4]float64{}, false
	}
	o := [4]float64{0, 0, 0, 1}
	for i := 0; i < len(fs) && i < 4; i++ {
		t, pc := strings.CutSuffix(fs[i], "%")
		n, err := strconv.ParseFloat(t, 64)
		if err != nil {
			return o, false
		}
		if pc {
			n /= 100
			if i < 3 {
				n *= 255
			}
		}
		o[i] = n
	}
	return o, true
}

// look is what text inside an element looks like. bg is "" when nothing is
// known about the background, for example because a picture or a style sheet
// sets it. out is the background the rebuilt page really has. font is the
// font size in pixels, 0 for the usual 16, and fade how much of the colour
// opacity takes away, 0 for none.
type look struct {
	fg, bg, out string
	font, fade  float64
}

// size is the font size in pixels.
func (l look) size() float64 {
	if l.font == 0 {
		return 16
	}
	return l.font
}

func (l look) with(n *html.Node, st style) look {
	if f, ok := fontSize(st["font-size"], l.size()); ok {
		l.font = max(f, 0.001)
	}
	if n.DataAtom == atom.Font {
		if f, ok := fontAttr(attr(n, "size"), l.size()); ok {
			l.font = max(f, 0.001)
		}
	}
	if v, ok := st["opacity"]; ok {
		t, pc := strings.CutSuffix(v, "%")
		if f, err := strconv.ParseFloat(t, 64); err == nil {
			if pc {
				f /= 100
			}
			l.fade = 1 - (1-l.fade)*min(max(f, 0), 1)
		}
	}
	if attr(n, "class") != "" && l.bg == "#ffffff" {
		l.bg = "" // a style sheet may have painted it
	}
	if c := colour(attr(n, "bgcolor")); c != "" {
		l.bg, l.out = c, c
	}
	if attr(n, "background") != "" {
		l.bg = ""
	}
	if n.DataAtom == atom.Font {
		if c := colour(attr(n, "color")); c != "" {
			l.fg = c
		}
	}
	if v := st["background"]; v != "" {
		for _, f := range fields(v) {
			if c := colour(f); c != "" {
				if _, ok := rgb(c); ok || strings.HasPrefix(c, "#") {
					l.bg, l.out = c, c
				}
			}
		}
		if strings.Contains(v, "url(") || strings.Contains(v, "gradient") {
			l.bg = ""
		}
	}
	if c := colour(st["background-color"]); c != "" && c != "transparent" && c != "inherit" {
		l.bg, l.out = c, c
	}
	if strings.Contains(st["background-image"], "(") {
		l.bg = ""
	}
	if c := colour(st["color"]); c != "" && c != "inherit" {
		l.fg = c
	}
	return l
}

// minContrast is the contrast ratio below which text is too faint to read.
// WCAG 2.2 asks 4.5 for body text and 3 for large text (1.4.3); light grey
// footers have about 2.8, and text that blends into its background less
// than 1.5.
const minContrast = 1.5

// faint reports text that can hardly be told from its background: its
// colour, with what opacity takes away, has a WCAG contrast ratio below
// minContrast. ok is false when one of the colours is not known.
func faint(fg, bg string, fade float64) (yes, ok bool) {
	f, ok1 := rgb(fg)
	if ok1 && f[3]*(1-fade) < 0.1 {
		return true, true
	}
	b, ok2 := rgb(bg)
	if !ok1 || !ok2 || b[3] < 1 {
		return false, false
	}
	a := min(max(f[3], 0), 1) * (1 - fade)
	var mix [3]float64
	for i := range mix {
		mix[i] = f[i]*a + b[i]*(1-a)
	}
	l1, l2 := luminance(mix[0], mix[1], mix[2]), luminance(b[0], b[1], b[2])
	return (max(l1, l2)+0.05)/(min(l1, l2)+0.05) < minContrast, true
}

// luminance is the relative luminance of an sRGB colour (WCAG 2.2, the
// definition under 1.4.3).
func luminance(r, g, b float64) float64 {
	lin := func(c float64) float64 {
		c = min(max(c, 0), 255) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
}

// minFont is the font size in pixels below which nobody reads text.
const minFont = 4

// fontSize reads a CSS font size, relative to the size of the element
// around it (CSS Fonts 4, 2.5). rem and the size keywords count from 16
// pixels, the usual default.
func fontSize(v string, parent float64) (float64, bool) {
	switch v {
	case "xx-small":
		return 9, true
	case "x-small":
		return 10, true
	case "small":
		return 13, true
	case "medium":
		return 16, true
	case "large":
		return 18, true
	case "x-large":
		return 24, true
	case "xx-large":
		return 32, true
	case "xxx-large":
		return 48, true
	case "smaller":
		return parent / 1.2, true
	case "larger":
		return parent * 1.2, true
	}
	for _, u := range []struct {
		s string
		m float64
	}{{"rem", 16}, {"em", parent}, {"%", parent / 100}, {"px", 1}, {"pt", 4.0 / 3}, {"pc", 16}, {"in", 96}, {"cm", 96 / 2.54}, {"mm", 96 / 25.4},
		{"q", 96 / 101.6}, {"ex", parent / 2}, {"ch", parent / 2}, {"vw", 10}, {"vh", 10}, {"vmin", 10}, {"vmax", 10}} {
		if t, ok := strings.CutSuffix(v, u.s); ok {
			n, err := strconv.ParseFloat(t, 64)
			if err != nil || t == "" || strings.ContainsAny(t, "xXnNiIpP_eE") {
				return 0, false
			}
			return n * u.m, true
		}
	}
	if n, err := strconv.ParseFloat(v, 64); err == nil && n == 0 {
		return 0, true // 0 needs no unit
	}
	return 0, false
}

// fontAttr reads the size of a font element: 1 to 7, or a step up or down
// from 3 (HTML, the legacy font size).
func fontAttr(v string, parent float64) (float64, bool) {
	v = strings.TrimSpace(v)
	n, err := strconv.Atoi(strings.TrimPrefix(v, "+"))
	if err != nil {
		return 0, false
	}
	if strings.HasPrefix(v, "+") || strings.HasPrefix(v, "-") {
		n += 3
	}
	return []float64{10, 10, 13, 16, 18, 24, 32, 48}[min(max(n, 1), 7)], true
}

// hidden reports whether the reader could not have seen n. Hidden text is
// used to feed filters and AI assistants words the reader never sees.
func hidden(n *html.Node, st style, l look) bool {
	for _, a := range n.Attr {
		if a.Key == "hidden" {
			return true
		}
	}
	if st["display"] == "none" || st["visibility"] == "hidden" || st["visibility"] == "collapse" || st["content-visibility"] == "hidden" {
		return true
	}
	own := l.with(n, st)
	if own.fade > 0.9 {
		return true
	}
	small := func(k string, max float64) bool {
		f, ok := length(st[k])
		return ok && f <= max
	}
	// A wrapper with font-size 0 is an old layout trick: its children set
	// their own size. Only text right inside it is hidden, which the text
	// itself checks.
	if own.size() < minFont && !resized(n, own.size(), 0) {
		return true
	}
	if v := st["overflow"]; v == "hidden" || v == "clip" {
		if small("max-height", 1) || small("height", 1) || small("width", 1) || small("max-width", 1) {
			return true
		}
	}
	if p := st["position"]; p == "absolute" || p == "fixed" {
		for _, k := range []string{"left", "top", "right", "bottom"} {
			if f, ok := length(st[k]); ok && (f <= -300 || f >= 4000) {
				return true
			}
		}
	}
	for _, k := range []string{"text-indent", "margin-left", "margin-top"} {
		if f, ok := length(st[k]); ok && f <= -300 {
			return true
		}
	}
	if v := st["transform"]; strings.HasPrefix(v, "scale(0") && !strings.HasPrefix(v, "scale(0.") {
		return true
	}
	if v := st["clip"] + st["clip-path"]; strings.Contains(v, "rect(0") && !strings.Contains(v, "auto") || strings.HasPrefix(v, "inset(50%") || strings.HasPrefix(v, "inset(100%") || strings.HasPrefix(v, "circle(0") {
		return true
	}
	// Text in the colour of its background, when both are known for sure.
	if !directText(n) {
		return false
	}
	yes, ok := faint(own.fg, own.bg, own.fade)
	return ok && yes
}

func directText(n *html.Node) bool {
	for k := n.FirstChild; k != nil; k = k.NextSibling {
		if k.Type == html.TextNode && strings.TrimSpace(k.Data) != "" {
			return true
		}
	}
	return false
}

// resized reports an element inside n that sets a size people can read,
// or a picture.
func resized(n *html.Node, size float64, d int) bool {
	if d > 40 {
		return true
	}
	for k := n.FirstChild; k != nil; k = k.NextSibling {
		if k.Type != html.ElementNode {
			continue
		}
		f, ok := fontSize(parseStyle(attr(k, "style"))["font-size"], size)
		if !ok {
			f = size
		}
		if f >= minFont || resized(k, f, d+1) || k.DataAtom == atom.Img {
			return true
		}
	}
	return false
}
