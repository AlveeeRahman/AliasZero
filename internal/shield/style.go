package shield

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"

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

// colourKey are the properties whose value is one colour.
var colourKey = map[string]bool{}

func init() {
	for _, k := range []string{"color", "background-color", "border-color", "border-top-color", "border-bottom-color", "border-left-color", "border-right-color"} {
		okStyle[k] = func(v string) bool { return colour(v) != "" }
		colourKey[k] = true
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
		v := s[k]
		if colourKey[k] {
			v = colour(v)
		}
		b.WriteString(k + ":" + v)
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

// colour returns a colour that is safe to write, or "". A colour given by a
// function is written again as the #rrggbb or #rrggbbaa it stands for, so
// the mail app paints exactly the colour the hidden text check judged. A
// function this package can't work out, such as color-mix() or lab(), is
// left out, and the text keeps the colour around it.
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
		c, ok := rgb(v)
		if !ok {
			return ""
		}
		hex := func(f float64) string { return fmt.Sprintf("%02x", int(math.Round(min(max(f, 0), 255)))) }
		out := "#" + hex(c[0]) + hex(c[1]) + hex(c[2])
		if c[3] < 1 {
			out += hex(c[3] * 255)
		}
		return out
	}
	if _, ok := namedRGB[v]; ok || v == "transparent" || v == "currentcolor" || v == "inherit" {
		return v
	}
	return ""
}

// namedRGB are the named colours of CSS Color Module Level 4, section 6.1.
var namedRGB = map[string][3]float64{}

func init() {
	f := strings.Fields(`aliceblue f0f8ff antiquewhite faebd7 aqua 00ffff aquamarine 7fffd4 azure f0ffff beige f5f5dc bisque ffe4c4 black 000000 blanchedalmond ffebcd blue 0000ff
	blueviolet 8a2be2 brown a52a2a burlywood deb887 cadetblue 5f9ea0 chartreuse 7fff00 chocolate d2691e coral ff7f50 cornflowerblue 6495ed cornsilk fff8dc crimson dc143c
	cyan 00ffff darkblue 00008b darkcyan 008b8b darkgoldenrod b8860b darkgray a9a9a9 darkgreen 006400 darkgrey a9a9a9 darkkhaki bdb76b darkmagenta 8b008b darkolivegreen 556b2f
	darkorange ff8c00 darkorchid 9932cc darkred 8b0000 darksalmon e9967a darkseagreen 8fbc8f darkslateblue 483d8b darkslategray 2f4f4f darkslategrey 2f4f4f
	darkturquoise 00ced1 darkviolet 9400d3 deeppink ff1493 deepskyblue 00bfff dimgray 696969 dimgrey 696969 dodgerblue 1e90ff firebrick b22222 floralwhite fffaf0
	forestgreen 228b22 fuchsia ff00ff gainsboro dcdcdc ghostwhite f8f8ff gold ffd700 goldenrod daa520 gray 808080 green 008000 greenyellow adff2f grey 808080
	honeydew f0fff0 hotpink ff69b4 indianred cd5c5c indigo 4b0082 ivory fffff0 khaki f0e68c lavender e6e6fa lavenderblush fff0f5 lawngreen 7cfc00 lemonchiffon fffacd
	lightblue add8e6 lightcoral f08080 lightcyan e0ffff lightgoldenrodyellow fafad2 lightgray d3d3d3 lightgreen 90ee90 lightgrey d3d3d3 lightpink ffb6c1 lightsalmon ffa07a
	lightseagreen 20b2aa lightskyblue 87cefa lightslategray 778899 lightslategrey 778899 lightsteelblue b0c4de lightyellow ffffe0 lime 00ff00 limegreen 32cd32
	linen faf0e6 magenta ff00ff maroon 800000 mediumaquamarine 66cdaa mediumblue 0000cd mediumorchid ba55d3 mediumpurple 9370db mediumseagreen 3cb371 mediumslateblue 7b68ee
	mediumspringgreen 00fa9a mediumturquoise 48d1cc mediumvioletred c71585 midnightblue 191970 mintcream f5fffa mistyrose ffe4e1 moccasin ffe4b5 navajowhite ffdead
	navy 000080 oldlace fdf5e6 olive 808000 olivedrab 6b8e23 orange ffa500 orangered ff4500 orchid da70d6 palegoldenrod eee8aa palegreen 98fb98 paleturquoise afeeee
	palevioletred db7093 papayawhip ffefd5 peachpuff ffdab9 peru cd853f pink ffc0cb plum dda0dd powderblue b0e0e6 purple 800080 rebeccapurple 663399 red ff0000
	rosybrown bc8f8f royalblue 4169e1 saddlebrown 8b4513 salmon fa8072 sandybrown f4a460 seagreen 2e8b57 seashell fff5ee sienna a0522d silver c0c0c0 skyblue 87ceeb
	slateblue 6a5acd slategray 708090 slategrey 708090 snow fffafa springgreen 00ff7f steelblue 4682b4 tan d2b48c teal 008080 thistle d8bfd8 tomato ff6347 turquoise 40e0d0
	violet ee82ee wheat f5deb3 white ffffff whitesmoke f5f5f5 yellow ffff00 yellowgreen 9acd32`)
	for i := 0; i+1 < len(f); i += 2 {
		n, _ := strconv.ParseUint(f[i+1], 16, 32)
		namedRGB[f[i]] = [3]float64{float64(n >> 16 & 255), float64(n >> 8 & 255), float64(n & 255)}
	}
}

// rgb gives the red, green, blue and alpha of a colour it understands: a
// name, #hex, rgb(), rgba(), hsl() and hsla() in the legacy and the modern
// syntax (CSS Color 4, sections 5 and 7). currentcolor and inherit depend
// on the element, so look resolves them.
func rgb(v string) ([4]float64, bool) {
	if v == "transparent" {
		return [4]float64{0, 0, 0, 0}, true
	}
	if c, ok := namedRGB[v]; ok {
		return [4]float64{c[0], c[1], c[2], 1}, true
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
	i := strings.IndexByte(v, '(')
	if i <= 0 || !strings.HasSuffix(v, ")") || len(v) > 80 {
		return [4]float64{}, false
	}
	fn := v[:i]
	fs := strings.FieldsFunc(v[i+1:len(v)-1], func(r rune) bool { return r == ',' || r == ' ' || r == '/' || r == '\t' })
	if len(fs) != 3 && len(fs) != 4 {
		return [4]float64{}, false
	}
	o := [4]float64{0, 0, 0, 1}
	if len(fs) == 4 {
		t, pc := strings.CutSuffix(fs[3], "%")
		a, ok := cssNumber(t)
		if !ok {
			return o, false
		}
		if pc {
			a /= 100
		}
		o[3] = min(max(a, 0), 1)
	}
	switch fn {
	case "rgb", "rgba":
		for k := 0; k < 3; k++ {
			t, pc := strings.CutSuffix(fs[k], "%")
			n, ok := cssNumber(t)
			if !ok {
				return o, false
			}
			if pc {
				n = n * 255 / 100
			}
			o[k] = min(max(n, 0), 255)
		}
		return o, true
	case "hsl", "hsla":
		h, ok := hue(fs[0])
		if !ok {
			return o, false
		}
		var sl [2]float64
		for k := 0; k < 2; k++ {
			n, ok := cssNumber(strings.TrimSuffix(fs[k+1], "%"))
			if !ok {
				return o, false
			}
			sl[k] = min(max(n, 0), 100) / 100
		}
		// CSS Color 4, section 7.1: hsl to rgb.
		f := func(n float64) float64 {
			k := math.Mod(n+h/30, 12)
			a := sl[0] * min(sl[1], 1-sl[1])
			return 255 * (sl[1] - a*max(-1, min(k-3, 9-k, 1)))
		}
		o[0], o[1], o[2] = f(0), f(8), f(4)
		return o, true
	}
	return o, false
}

// cssNumber reads a plain CSS number: digits, a point, a sign.
func cssNumber(s string) (float64, bool) {
	if s == "" || len(s) > 12 || strings.ContainsAny(s, "xXnNiIpP_eE") {
		return 0, false
	}
	n, err := strconv.ParseFloat(s, 64)
	return n, err == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
}

// hue reads an angle in degrees, with deg, grad, rad or turn, or none.
func hue(s string) (float64, bool) {
	m := 1.0
	for _, u := range []struct {
		s string
		m float64
	}{{"deg", 1}, {"grad", 0.9}, {"rad", 180 / math.Pi}, {"turn", 360}} {
		if t, ok := strings.CutSuffix(s, u.s); ok {
			s, m = t, u.m
			break
		}
	}
	n, ok := cssNumber(s)
	if !ok {
		return 0, false
	}
	n = math.Mod(n*m, 360)
	if n < 0 {
		n += 360
	}
	return n, true
}

// look is what text inside an element looks like. bg is "" when nothing is
// known about the background, for example because a picture or a style sheet
// sets it. out and ink are the background and the text colour the rebuilt
// page really has. font is the
// font size in pixels, 0 for the usual 16, and fade how much of the colour
// opacity takes away, 0 for none.
type look struct {
	fg, bg, out string
	ink         string // the text colour the copy has, beside out
	font, fade  float64
	symbols     bool // the font draws symbols in place of letters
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
		if v := attr(n, "face"); v != "" {
			l.symbols = symbolFont(v)
		}
	}
	if v := st["font-family"]; v != "" {
		l.symbols = symbolFont(v)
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
	own := false // the element sets its text colour
	if n.DataAtom == atom.Font {
		if c := colour(attr(n, "color")); c != "" {
			l.fg, own = c, true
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
	if c := colour(st["color"]); c != "" && c != "inherit" && c != "currentcolor" {
		l.fg, own = c, true // currentcolor as a colour is the colour around it (CSS Color 4, 6.4)
	}
	if n.DataAtom == atom.Body {
		if c := colour(attr(n, "text")); c != "" {
			l.fg, own = c, true // the legacy text colour of the page
		}
	}
	if own {
		l.ink = l.fg
	}
	// A background in currentcolor is painted in the text's own colour.
	if colour(st["background-color"]) == "currentcolor" || strings.Contains(" "+st["background"]+" ", " currentcolor ") {
		l.bg, l.out = l.fg, l.ink
	}
	return l
}

// symbolFont reports a font list whose first font draws symbols in place of
// letters: what people see is pictures, what an AI reads is the words.
func symbolFont(v string) bool {
	first, _, _ := strings.Cut(v, ",")
	switch strings.ToLower(strings.Join(strings.Fields(strings.Trim(strings.TrimSpace(first), `"'`)), " ")) {
	case "wingdings", "wingdings 2", "wingdings 3", "webdings", "symbol", "zapf dingbats", "zapfdingbats", "itc zapf dingbats", "marlett":
		return true
	}
	return false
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
	}{
		// Viewport units count on the narrow side of a small phone, 320
		// pixels: a size people can't read there is hidden from them. They
		// come first, since "vmin" ends like "in".
		{"vmin", 3.2}, {"vmax", 3.2}, {"vw", 3.2}, {"vh", 3.2},
		{"rem", 16}, {"em", parent}, {"%", parent / 100}, {"px", 1}, {"pt", 4.0 / 3}, {"pc", 16}, {"in", 96}, {"cm", 96 / 2.54}, {"mm", 96 / 25.4},
		{"q", 96 / 101.6}, {"ex", parent / 2}, {"ch", parent / 2}} {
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

// hidden reports whether the reader could not have seen n, whatever its
// colour. Hidden text is used to feed filters and AI assistants words the
// reader never sees. Text that only blends in is for pale to find.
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
	if !directText(n) {
		return false
	}
	// Words in a symbol font. Outlook writes a smiley as one letter in
	// Wingdings, which is no word.
	if own.symbols && letters(n) >= 4 {
		return true
	}
	// See-through text is hidden on purpose: nobody writes in it.
	f, ok := rgb(own.fg)
	return ok && f[3]*(1-own.fade) < 0.1
}

// pale reports text in the colour of its background, when both are known
// for sure. An attacker writes it to hide words. An honest sender does too,
// without knowing it: text copied from a dark page or typed in a dark mail
// app stays white, on a page the reader sees as white.
func pale(n *html.Node, st style, l look) bool {
	if !directText(n) {
		return false
	}
	own := l.with(n, st)
	yes, ok := faint(own.fg, own.bg, own.fade)
	return ok && yes
}

// letters counts the letters and digits of the text right inside n.
func letters(n *html.Node) int {
	c := 0
	for k := n.FirstChild; k != nil && c < 4; k = k.NextSibling {
		if k.Type == html.TextNode {
			for _, r := range k.Data {
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					c++
				}
			}
		}
	}
	return c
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
