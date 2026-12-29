package mailhost

import (
	"errors"
	"strings"
)

// sieveRisk reads a user Sieve script (RFC 5228) and reports why it can
// send mail that looks as if another customer sent it, or "" when it
// can't: a vacation reply with :from (RFC 5230 section 4.5), which may name
// any address, a redirect (RFC 5228 section 4.2), which Stalwart sends on
// with no DMARC check for local mailboxes, or a command of the extensions
// that rewrite header lines, editheader (RFC 5293: addheader,
// deleteheader) and enclose and replace (RFC 5703). A script that can't be
// read is reported as a risk, since
// Stalwart only stores scripts it can compile and this reader is the
// simpler of the two.
//
// Only commands and tests are identifiers in Sieve: names in strings and
// comments are data, and identifiers are not case sensitive (RFC 5228
// section 8.1), so the script is split into tokens first.
func sieveRisk(script string) (risk string) {
	toks, err := sieveTokens(script)
	if err != nil {
		return "it could not be read"
	}
	for i, t := range toks {
		if t.kind != tokIdent {
			continue
		}
		switch t.text {
		case "redirect":
			if risk == "" {
				risk = "it redirects mail"
			}
		case "addheader", "deleteheader", "enclose", "replace":
			if risk == "" {
				risk = "it changes header lines (" + t.text + ")"
			}
		case "vacation":
			// The command's arguments run to its ";". A new identifier
			// can't come before it, so stopping there too keeps a script
			// of many bare "vacation" words linear.
			for _, a := range toks[i+1:] {
				if a.kind == tokIdent || (a.kind == tokPunct && (a.text == ";" || a.text == "{" || a.text == "}")) {
					break
				}
				if a.kind == tokTag && a.text == ":from" && risk == "" {
					risk = "its automatic reply sets its own From address (vacation :from)"
				}
			}
		}
	}
	return risk
}

type sieveTokKind int

const (
	tokIdent sieveTokKind = iota
	tokTag
	tokNumber
	tokString
	tokPunct
)

type sieveTok struct {
	kind sieveTokKind
	text string // identifiers and tags in lower case; strings are not kept
}

var errSieveSyntax = errors.New("sieve: unreadable script")

// sieveTokens splits a script into the tokens of RFC 5228 section 8.1:
// identifiers, tags, numbers, quoted and multi-line strings, and the
// punctuation of commands. Comments and white space are dropped.
func sieveTokens(s string) ([]sieveTok, error) {
	var out []sieveTok
	isAlpha := func(c byte) bool { return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z') }
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return nil, errSieveSyntax
			}
			i += 2 + end + 2
		case c == '"':
			i++
			for {
				if i >= len(s) {
					return nil, errSieveSyntax
				}
				if s[i] == '\\' {
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				i++
			}
			out = append(out, sieveTok{kind: tokString})
		case c == ':':
			j := i + 1
			if j >= len(s) || !isAlpha(s[j]) {
				return nil, errSieveSyntax
			}
			for j < len(s) && (isAlpha(s[j]) || isDigit(s[j])) {
				j++
			}
			out = append(out, sieveTok{kind: tokTag, text: strings.ToLower(s[i:j])})
			i = j
		case isDigit(c):
			for i < len(s) && isDigit(s[i]) {
				i++
			}
			if i < len(s) && strings.IndexByte("KkMmGg", s[i]) >= 0 {
				i++
			}
			out = append(out, sieveTok{kind: tokNumber})
		case isAlpha(c):
			j := i
			for j < len(s) && (isAlpha(s[j]) || isDigit(s[j])) {
				j++
			}
			word := strings.ToLower(s[i:j])
			if word == "text" && j < len(s) && s[j] == ':' {
				// A multi-line string runs from the end of this line to a
				// line that holds only a dot (RFC 5228 section 2.4.2).
				nl := strings.IndexByte(s[j:], '\n')
				if nl < 0 {
					return nil, errSieveSyntax
				}
				k := j + nl + 1
				for {
					if k >= len(s) {
						return nil, errSieveSyntax
					}
					e := strings.IndexByte(s[k:], '\n')
					line := s[k:]
					if e >= 0 {
						line = s[k : k+e]
					}
					if strings.TrimSuffix(line, "\r") == "." {
						if e < 0 {
							k = len(s)
						} else {
							k += e + 1
						}
						break
					}
					if e < 0 {
						return nil, errSieveSyntax
					}
					k += e + 1
				}
				out = append(out, sieveTok{kind: tokString})
				i = k
				continue
			}
			out = append(out, sieveTok{kind: tokIdent, text: word})
			i = j
		case strings.IndexByte(";,()[]{}", c) >= 0:
			out = append(out, sieveTok{kind: tokPunct, text: string(c)})
			i++
		default:
			return nil, errSieveSyntax
		}
	}
	return out, nil
}
