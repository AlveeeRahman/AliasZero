package shield

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

// rtfField is the instruction of one field in an RTF file: the bytes of its
// \fldinst group and the text Word reads from them.
type rtfField struct {
	start, end int
	text       strings.Builder
}

// rtfGroup is what one open group of an RTF file says about its text.
type rtfGroup struct {
	start  int
	uc     int         // characters after \uN that only readers without Unicode show
	fields []*rtfField // the field instructions this group is part of, innermost last
	skip   bool        // an ignorable destination inside an instruction: not field text
	star   bool        // \* came first in the group
	first  bool        // nothing but \* has come yet
}

// Limits for reading an RTF file's fields. Word documents nest groups a few
// dozen deep and fields a few deep.
const (
	maxRTFDepth  = 1000
	maxRTFNested = 8
)

// rtfFields finds every field instruction in an RTF file the way Word reads
// it (RTF 1.9.1, "Fields": {\field{\*\fldinst ...}{\fldrslt ...}}). The
// instruction is the text of the \fldinst group: groups inside it are joined,
// control words and line breaks are left out, \'hh and \uN are the
// characters they stand for, and the result of a field inside it counts as
// its text too. ok is false for a file nobody can read the same way twice.
func rtfFields(b []byte) (fields []*rtfField, ok bool) {
	var stack []*rtfGroup
	top := func() *rtfGroup {
		if len(stack) == 0 {
			return nil
		}
		return stack[len(stack)-1]
	}
	pending := 0 // fallback characters still to skip after \uN
	add := func(s string) {
		g := top()
		if g == nil || g.skip {
			return
		}
		if pending > 0 {
			pending--
			return
		}
		for _, f := range g.fields {
			if f.text.Len() < 64<<10 {
				f.text.WriteString(s)
			}
		}
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch c {
		case '{':
			if len(stack) >= maxRTFDepth {
				return nil, false
			}
			g := &rtfGroup{start: i, uc: 1, first: true}
			if p := top(); p != nil {
				g.uc, g.fields, g.skip = p.uc, p.fields, p.skip
			}
			stack = append(stack, g)
			pending = 0
			continue
		case '}':
			g := top()
			if g == nil {
				continue // Word ignores a stray close
			}
			stack = stack[:len(stack)-1]
			if n := len(g.fields); n > 0 && g.fields[n-1].start == g.start && (len(stack) == 0 || len(stack[len(stack)-1].fields) < n) {
				g.fields[n-1].end = i + 1
			}
			pending = 0
			continue
		case '\r', '\n':
			continue
		case '\\':
		default:
			add(string(rune(c)))
			if g := top(); g != nil {
				g.first = false
			}
			continue
		}
		// A control word or symbol.
		if i+1 >= len(b) {
			break
		}
		g := top()
		n := b[i+1]
		if !isLetter(n) {
			i++
			switch n {
			case '\\', '{', '}':
				add(string(rune(n)))
			case '~':
				add(" ")
			case '_':
				add("-")
			case '\'':
				if i+2 < len(b) {
					if v, err := strconv.ParseUint(string(b[i+1:i+3]), 16, 8); err == nil {
						add(string(rune(v)))
						i += 2
					}
				}
			case '*':
				if g != nil && g.first {
					g.star = true
				}
				continue
			case '\r', '\n':
				add(" ") // a paragraph mark
			}
			if g != nil {
				g.first = false
			}
			continue
		}
		j := i + 1
		for j < len(b) && j-i <= 32 && isLetter(b[j]) {
			j++
		}
		word := string(b[i+1 : j])
		k := j
		if k < len(b) && b[k] == '-' {
			k++
		}
		for k < len(b) && k-j <= 10 && b[k] >= '0' && b[k] <= '9' {
			k++
		}
		param, hasParam := 0, k > j && b[k-1] != '-'
		if hasParam {
			param, _ = strconv.Atoi(string(b[j:k]))
		}
		if k < len(b) && b[k] == ' ' {
			k++ // the space that ends a control word is part of it
		}
		i = k - 1
		switch word {
		case "fldinst":
			if g == nil || len(g.fields) >= maxRTFNested {
				return nil, false
			}
			f := &rtfField{start: g.start, end: len(b)}
			g.fields = append(append([]*rtfField{}, g.fields...), f)
			g.skip = false
			fields = append(fields, f)
		case "bin":
			if param < 0 || param > len(b)-i-1 {
				return nil, false
			}
			i += param
		case "u":
			if hasParam {
				// \uN is a signed 16-bit number (RTF 1.9.1). Outside that
				// range a reader may wrap it to any letter, \u65604 to "D",
				// so the file is not read as harmless.
				if param < -32768 || param > 65535 {
					return nil, false
				}
				if param < 0 {
					param += 65536
				}
				add(string(rune(param)))
				if g != nil {
					pending = g.uc
				}
			}
		case "uc":
			if g != nil && hasParam && param >= 0 && param < 10 {
				g.uc = param
			}
		case "par", "line", "tab", "sect", "page", "cell", "row", "emspace", "enspace", "qmspace":
			add(" ")
		case "ldblquote", "rdblquote":
			add(`"`)
		case "lquote", "rquote":
			add("'")
		case "emdash", "endash":
			add("-")
		default:
			// Another destination inside an instruction, such as a bookmark,
			// is not part of its text. A field's result is.
			if g != nil && g.first && g.star && len(g.fields) > 0 && word != "fldrslt" {
				g.skip = true
			}
		}
		if g != nil {
			g.first = false
		}
	}
	return fields, true
}

// rtfLinkRe is the target of a HYPERLINK field, quoted or not.
var rtfLinkRe = regexp.MustCompile(`(?i)\bHYPERLINK\s+(?:"([^"]*)"|(\S+))`)

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// rtf takes out of an RTF file the instructions of fields that run a
// program, load a file or picture from elsewhere, or write mail from the
// owner's address. Each such field keeps the result it last showed, so the
// text reads the same. ok is false when the file can't be read.
func (c *cleaner) rtf(b []byte, what map[string]bool) ([]byte, bool) {
	fields, ok := rtfFields(b)
	if !ok {
		return nil, false
	}
	type cut struct {
		start, end int
		with       string
	}
	var cuts []cut
	for _, f := range fields {
		text := strings.Join(strings.Fields(f.text.String()), " ")
		with := `{\*\fldinst }`
		switch {
		case badField(text):
			what["fields that load or start something"] = true
		case c.mailField(text):
			// A mail link writes to the start address, as in a page. One
			// that can't be a start address loses its target.
			m := rtfLinkRe.FindStringSubmatch(text)
			nt, mail := "", false
			if m != nil {
				nt, mail = c.mailText(m[1] + m[2])
			}
			if mail && nt == m[1]+m[2] {
				continue // a link to the support address itself
			}
			if mail && nt != "" && !strings.ContainsAny(nt, `\{}"`) && isASCII(nt) {
				c.rep.Changed++
				with = `{\*\fldinst HYPERLINK "` + nt + `"}`
			} else {
				what["mail links that would write from your own address"] = true
			}
		default:
			continue
		}
		// An outer field that holds this one goes as a whole, so inner ones
		// that are cut with it are left to it.
		if n := len(cuts); n > 0 && cuts[n-1].start <= f.start && f.end <= cuts[n-1].end {
			continue
		}
		cuts = append(cuts, cut{f.start, f.end, with})
	}
	if len(cuts) == 0 {
		return b, true
	}
	var out bytes.Buffer
	at := 0
	for _, x := range cuts {
		if x.start < at {
			continue
		}
		out.Write(b[at:x.start])
		out.WriteString(x.with)
		if x.end == len(b) {
			out.WriteString("}") // the file ended inside it
		}
		at = x.end
	}
	out.Write(b[at:])
	return out.Bytes(), true
}
