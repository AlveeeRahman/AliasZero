package relay

import (
	"bytes"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// A mail app shows some characters as nothing and others as a plain letter
// of another code point, so an address can read whole on screen while its
// bytes don't spell it: a zero-width space or soft hyphen inside it
// (Default_Ignorable_Code_Point, Unicode DerivedCoreProperties.txt), a
// full-width "＠" or letters that NFKC folds to ASCII (UAX 15), or the
// address written backwards inside a right-to-left override (UAX 9, rules
// X4 and L2). The scrubber also reads text the way the customer sees it,
// finds the owner's address there and replaces the raw bytes behind it.
//
// Text the owner types on purpose, such as "owner @ example.com" or "owner
// at example dot com", is not an address to a mail app and is left as
// written.

// ignorable reports whether r is a Default_Ignorable_Code_Point: the
// property is Other_Default_Ignorable_Code_Point, Cf and Variation_Selector,
// without White_Space, U+FFF9..U+FFFB, U+13430..U+1343F and
// Prepended_Concatenation_Mark.
func ignorable(r rune) bool {
	if r < 0x80 {
		return false
	}
	switch {
	case r >= 0xFFF9 && r <= 0xFFFB, r >= 0x13430 && r <= 0x1343F:
		return false
	case unicode.Is(unicode.White_Space, r), unicode.Is(unicode.Prepended_Concatenation_Mark, r):
		return false
	}
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || unicode.Is(unicode.Variation_Selector, r)
}

const (
	bidiLRE, bidiRLE, bidiPDF, bidiLRO, bidiRLO = '\u202A', '\u202B', '\u202C', '\u202D', '\u202E'
	bidiLRI, bidiRLI, bidiFSI, bidiPDI          = '\u2066', '\u2067', '\u2068', '\u2069'
	maxBidiDepth                                = 125 // UAX 9 section 3.3.2, max_depth
)

func bidiControl(r rune) bool {
	return r >= bidiLRE && r <= bidiRLO || r >= bidiLRI && r <= bidiPDI
}

// paragraphEnd reports whether r ends a paragraph, which ends every
// embedding and override (UAX 9 rule P1, bidi class B).
func paragraphEnd(r rune) bool {
	return r == '\n' || r == '\r' || r == 0x1C || r == 0x1D || r == 0x1E || r == 0x85 || r == 0x2029
}

type foldRune struct {
	r          rune
	start, end int32 // raw[start:end] makes up this character
}

// visualOrder puts runes in the order a reader shows them, as far as
// overrides go: a run inside a right-to-left override reads backwards. Only
// overrides force the order of letters, so embeddings and isolates are
// tracked only to pair each PDF and PDI with its opener.
func visualOrder(rs []foldRune) []foldRune {
	if !bytesHaveOverride(rs) {
		return rs
	}
	type entry struct {
		level   int
		isolate bool
	}
	levels := make([]int, len(rs))
	var stack []entry
	level, overflow, maxLevel := 0, 0, 0
	for i, fr := range rs {
		switch r := fr.r; {
		case paragraphEnd(r):
			stack, level, overflow = stack[:0], 0, 0
		case r == bidiRLO || r == bidiLRO || r == bidiRLE || r == bidiLRE || r == bidiRLI || r == bidiLRI || r == bidiFSI:
			if len(stack) >= maxBidiDepth {
				overflow++
				break
			}
			isolate := r == bidiRLI || r == bidiLRI || r == bidiFSI
			stack = append(stack, entry{level, isolate})
			switch r {
			case bidiRLO:
				level = level + 1 | 1 // the next odd level
			case bidiLRO:
				level = (level + 2) &^ 1 // the next even level
			}
		case r == bidiPDF:
			if overflow > 0 {
				overflow--
			} else if n := len(stack); n > 0 && !stack[n-1].isolate {
				level, stack = stack[n-1].level, stack[:n-1]
			}
		case r == bidiPDI:
			overflow = 0
			for n := len(stack); n > 0; n = len(stack) {
				e := stack[n-1]
				level, stack = e.level, stack[:n-1]
				if e.isolate {
					break
				}
			}
		}
		levels[i] = level
		maxLevel = max(maxLevel, level)
	}
	out := append([]foldRune(nil), rs...)
	lv := append([]int(nil), levels...)
	// UAX 9 rule L2: from the highest level down to the lowest odd one,
	// reverse every run at that level or higher.
	for k := maxLevel; k >= 1; k-- {
		for i := 0; i < len(out); {
			if lv[i] < k {
				i++
				continue
			}
			j := i
			for j < len(out) && lv[j] >= k {
				j++
			}
			for a, b := i, j-1; a < b; a, b = a+1, b-1 {
				out[a], out[b] = out[b], out[a]
				lv[a], lv[b] = lv[b], lv[a]
			}
			i = j
		}
	}
	return out
}

func bytesHaveOverride(rs []foldRune) bool {
	for _, fr := range rs {
		if fr.r == bidiRLO || fr.r == bidiLRO {
			return true
		}
	}
	return false
}

// foldView is text as a reader shows it, with the raw bytes behind every
// byte when withMap is set.
type foldView struct {
	text []byte
	at   []viewUnit
}

// foldText reads text whose byte i comes from raw[at[i].start:at[i].end]
// (or from byte i itself when at is nil) as a reader shows it. ok is false
// when nothing in it can read differently, which is always so for ASCII.
func foldText(text []byte, at []viewUnit, withMap bool) (foldView, bool) {
	ascii := true
	for _, c := range text {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return foldView{}, false
	}
	v := foldView{text: make([]byte, 0, len(text))}
	if withMap {
		v.at = make([]viewUnit, 0, len(text))
	}
	var buf [utf8.UTFMax]byte
	emit := func(fr foldRune) {
		if ignorable(fr.r) {
			return
		}
		var s []byte
		if fr.r < 0x80 {
			s = []byte{byte(fr.r)}
		} else {
			n := utf8.EncodeRune(buf[:], fr.r)
			s = norm.NFKC.Bytes(buf[:n])
		}
		v.text = append(v.text, s...)
		if withMap {
			for range s {
				v.at = append(v.at, viewUnit{fr.start, fr.end})
			}
		}
	}
	// One paragraph at a time: overrides end with it (UAX 9 rule P1), so
	// only a paragraph that holds one is kept whole to be put in order.
	var para []foldRune
	for i := 0; i < len(text); {
		end := len(text)
		for j := i; j < len(text); {
			r, n := utf8.DecodeRune(text[j:])
			j += n
			if paragraphEnd(r) {
				end = j
				break
			}
		}
		ordered := bytes.Contains(text[i:end], []byte("\u202e")) || bytes.Contains(text[i:end], []byte("\u202d"))
		para = para[:0]
		for i < end {
			r, n := utf8.DecodeRune(text[i:])
			fr := foldRune{r: r, start: int32(i), end: int32(i + n)}
			if at != nil {
				fr.start, fr.end = at[i].start, at[i].end
				for _, u := range at[i : i+n] {
					fr.start, fr.end = min(fr.start, u.start), max(fr.end, u.end)
				}
			}
			if ordered {
				para = append(para, fr)
			} else {
				emit(fr)
			}
			i += n
		}
		if ordered {
			for _, fr := range visualOrder(para) {
				emit(fr)
			}
		}
	}
	return v, true
}

// foldHas reports whether b, read as a reader shows it, names an owner
// address or the owner's name where it labels an address.
func (s *scrubber) foldHas(b []byte) bool {
	v, ok := foldText(b, nil, false)
	return ok && s.plainHas(v.text)
}

// plainHas is has without folding.
func (s *scrubber) plainHas(b []byte) bool {
	if s.re.Match(b) {
		return true
	}
	for _, n := range s.names {
		if n.re.Match(b) {
			return true
		}
	}
	return false
}

// rawSpan is the raw range that the view bytes at[a:b] come from, and
// whether it reads backwards, as inside a right-to-left override.
func rawSpan(at []viewUnit, a, b int) (start, end int, backwards bool) {
	start, end = int(at[a].start), int(at[a].end)
	for _, u := range at[a:b] {
		start, end = min(start, int(u.start)), max(end, int(u.end))
	}
	return start, end, at[a].start > at[b-1].start
}

// reverseRunes writes s backwards, so that it reads right inside a
// right-to-left override.
func reverseRunes(s string) string {
	rs := []rune(s)
	for a, b := 0, len(rs)-1; a < b; a, b = a+1, b-1 {
		rs[a], rs[b] = rs[b], rs[a]
	}
	return string(rs)
}

// foldEdits finds the owner's addresses and names in a folded view and
// returns the raw edits that replace them. keep, when set, returns raw
// bytes inside a replaced range that must stay, such as HTML tags.
func (s *scrubber) foldEdits(v foldView, keep func(start, end int) []byte) []viewEdit {
	var edits []viewEdit
	add := func(a, b int, repl string) {
		if a >= b {
			return
		}
		start, end, back := rawSpan(v.at, a, b)
		if back {
			repl = reverseRunes(repl)
		}
		r := []byte(repl)
		if keep != nil {
			r = append(r, keep(start, end)...)
		}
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
	return edits
}

// foldPass replaces, in raw, the owner's addresses and names that only read
// whole once raw is read as a reader shows it.
func (s *scrubber) foldPass(raw []byte) []byte {
	for range 3 {
		if !s.foldHas(raw) {
			return raw
		}
		v, _ := foldText(raw, nil, true)
		edits := s.foldEdits(v, nil)
		if len(edits) == 0 {
			return raw
		}
		s.found = true
		raw = applyEdits(raw, edits)
	}
	return raw
}

// flowView joins the soft line breaks of format=flowed text (RFC 3676
// section 4.2) without the space that marks them, so that an address split
// by one reads whole. Each view byte maps to its own raw byte.
func flowView(raw []byte) ([]byte, []viewUnit) {
	text := make([]byte, 0, len(raw))
	at := make([]viewUnit, 0, len(raw))
	emit := func(a, b int) {
		for i := a; i < b; i++ {
			text = append(text, raw[i])
			at = append(at, viewUnit{int32(i), int32(i + 1)})
		}
	}
	type line struct{ start, end, next int } // raw[start:end] without the line end, next line at next
	var lines []line
	for i := 0; i < len(raw); {
		j := bytes.IndexByte(raw[i:], '\n')
		next := len(raw)
		end := len(raw)
		if j >= 0 {
			end, next = i+j, i+j+1
		}
		e := end
		if e > i && raw[e-1] == '\r' {
			e--
		}
		lines = append(lines, line{i, e, next})
		i = next
	}
	joined := false // the previous line ended in a soft break at the same depth
	for k, l := range lines {
		s := string(raw[l.start:l.end])
		d, txt := flowedLine(s)
		from := l.start
		if joined {
			from = l.end - len(txt) // drop the quote marks and the stuffing
		}
		soft := strings.HasSuffix(txt, " ") && txt != "-- "
		if soft && k+1 < len(lines) {
			if nd, _ := flowedLine(string(raw[lines[k+1].start:lines[k+1].end])); nd == d {
				emit(from, l.end-1) // without the space and the line end
				joined = true
				continue
			}
		}
		emit(from, l.next)
		joined = false
	}
	return text, at
}

// flowHas reports whether flowed text, its soft breaks joined, names the
// owner.
func (s *scrubber) flowHas(raw []byte) bool {
	text, _ := flowView(raw)
	if s.plainHas(text) {
		return true
	}
	v, ok := foldText(text, nil, false)
	return ok && s.plainHas(v.text)
}

// flowPass replaces an address that a soft line break splits, and re-wraps
// the text when a replaced range held a line break.
func (s *scrubber) flowPass(raw []byte, delsp bool) []byte {
	for range 3 {
		if !s.flowHas(raw) {
			return raw
		}
		text, at := flowView(raw)
		v, ok := foldText(text, at, true)
		if !ok {
			v = foldView{text, at}
		}
		edits := s.foldEdits(v, nil)
		if len(edits) == 0 {
			return raw
		}
		s.found = true
		broke := false
		for _, e := range edits {
			broke = broke || bytes.IndexByte(raw[e.start:e.end], '\n') >= 0
		}
		raw = applyEdits(raw, edits)
		if broke {
			raw = reflow(unflow(raw, delsp), delsp)
		}
	}
	return raw
}

// keepTags is the keep function for an HTML view: the tags inside a
// replaced range stay, so the markup around it stays whole.
func keepTags(raw []byte, tags []viewUnit) func(start, end int) []byte {
	return func(start, end int) []byte {
		var out []byte
		i := sort.Search(len(tags), func(i int) bool { return int(tags[i].start) >= start })
		for ; i < len(tags) && int(tags[i].end) <= end; i++ {
			out = append(out, raw[tags[i].start:tags[i].end]...)
		}
		return out
	}
}
