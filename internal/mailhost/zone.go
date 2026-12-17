package mailhost

import (
	"strings"
)

// Record is one DNS record from a zone file.
type Record struct {
	Name  string // owner name, lower case, no trailing dot
	Type  string // TXT, MX, CNAME, SRV and so on
	Value string // TXT: the strings joined; others: the data as written, trailing dots removed from names
}

// ParseZone reads the zone file text Stalwart gives for a domain. It handles
// what Stalwart writes: one record per line, a TXT record split over several
// quoted strings inside parentheses, an optional TTL and class, and comments
// after ";". Lines it can't read are skipped.
func ParseZone(text string) []Record {
	var out []Record
	for _, line := range joinParens(text) {
		toks := tokens(line)
		if len(toks) < 3 {
			continue
		}
		name := toks[0].text
		rest := toks[1:]
		// Skip an optional TTL and class, in either order.
		for i := 0; i < 2 && len(rest) > 0 && !rest[0].quoted; i++ {
			t := strings.ToUpper(rest[0].text)
			if t == "IN" || t == "CH" || t == "HS" || isDigits(t) {
				rest = rest[1:]
			}
		}
		if len(rest) < 2 {
			continue
		}
		r := Record{Name: trimDot(strings.ToLower(name)), Type: strings.ToUpper(rest[0].text)}
		data := rest[1:]
		if r.Type == "TXT" {
			var b strings.Builder
			for _, t := range data {
				b.WriteString(t.text)
			}
			r.Value = b.String()
		} else {
			parts := make([]string, len(data))
			for i, t := range data {
				parts[i] = trimDot(t.text)
			}
			r.Value = strings.Join(parts, " ")
		}
		out = append(out, r)
	}
	return out
}

// joinParens drops comments and puts a record that spans lines inside
// parentheses on one line.
func joinParens(text string) []string {
	var lines []string
	var cur strings.Builder
	depth := 0
	inQuote := false
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			lines = append(lines, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case inQuote:
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(text) {
				i++
				cur.WriteByte(text[i])
			} else if c == '"' {
				inQuote = false
			}
		case c == '"':
			inQuote = true
			cur.WriteByte(c)
		case c == ';':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			i--
		case c == '(':
			depth++
			cur.WriteByte(' ')
		case c == ')':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(' ')
		case c == '\n':
			if depth == 0 {
				flush()
			} else {
				cur.WriteByte(' ')
			}
		case c == '\r':
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return lines
}

type token struct {
	text   string
	quoted bool
}

func tokens(line string) []token {
	var out []token
	for i := 0; i < len(line); {
		switch c := line[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '"':
			var b strings.Builder
			i++
			for i < len(line) && line[i] != '"' {
				if line[i] == '\\' && i+1 < len(line) {
					i++
				}
				b.WriteByte(line[i])
				i++
			}
			i++
			out = append(out, token{b.String(), true})
		default:
			j := i
			for j < len(line) && line[j] != ' ' && line[j] != '\t' && line[j] != '"' {
				j++
			}
			out = append(out, token{line[i:j], false})
			i = j
		}
	}
	return out
}

func trimDot(s string) string { return strings.TrimSuffix(s, ".") }

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
