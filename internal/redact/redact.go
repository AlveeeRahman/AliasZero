// Package redact keeps personal data and reply tokens out of logs.
//
// Logs end up in journald, in support tickets and in screenshots. A reply
// token in a log line is half of what it takes to answer as support, and an
// address in a log line is personal data the customer never agreed to share.
package redact

import (
	"html"
	"mime"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/width"
)

// Email masks an address as j***@customer.example. The domain stays, because
// it is what you need to tell Gmail from Proton when something fails.
func Email(addr string) string {
	local, domain, ok := strings.Cut(strings.TrimSpace(addr), "@")
	if !ok || local == "" {
		return "***"
	}
	r, _ := utf8.DecodeRuneInString(local)
	return string(r) + "***@" + domain
}

// Token shows the first four characters of a reply token, enough to match a
// log line with aliaszero threads and far too few to use.
func Token(token string) string {
	if len(token) <= 4 {
		return "****"
	}
	return token[:4] + "…"
}

// emailRe matches an address with a quoted local part, or one of every
// character RFC 5322 section 3.2.3 allows in an atom, and a Unicode domain
// or an address literal (RFC 5321 section 4.1.3), as SMTPUTF8 servers echo
// them.
var emailRe = regexp.MustCompile(`(?:"[^"\r\n@]*"|[\p{L}\p{N}!#$%&'*+/=?^_` + "`" + `{|}~.\-]+)@(?:\[[^\]\s@]{1,64}\]|[\p{L}\p{N}.\-]+\.\p{L}[\p{L}\p{N}\-]+)`)

// wordRe matches an RFC 2047 encoded word.
var wordRe = regexp.MustCompile(`=\?[^?\s]{1,40}\?[bBqQ]\?[^?\s]{0,400}\?=`)

var words = &mime.WordDecoder{}

// Text masks every address in s, for example an SMTP error that echoes the
// recipient. Reply addresses lose their token too. An address hidden from
// the pattern is found first: invisible characters are taken out, an @
// written as %40 (also encoded again, as %2540), as an HTML character
// reference, full width, "(at)" or "\@" is read as @, a percent-encoded
// address in a mail link is decoded, and an encoded word that holds an @
// is decoded. Text with no address in it comes back as it was.
func Text(s string) string {
	n := normal(s)
	out := emailRe.ReplaceAllStringFunc(n, Email)
	if out == n {
		return s // nothing to mask, so the line stays as it was written
	}
	return out
}

// normal is s with the hidden forms of an address written plainly.
func normal(s string) string {
	if strings.ContainsFunc(s, invisible) {
		s = strings.Map(func(r rune) rune {
			if invisible(r) {
				return -1
			}
			return r
		}, s)
	}
	if strings.ContainsAny(s, "\uff20\ufe6b") {
		s = width.Fold.String(strings.ReplaceAll(s, "\ufe6b", "@"))
	}
	if strings.Contains(s, "&") {
		s = entityRe.ReplaceAllStringFunc(s, func(e string) string {
			if d := html.UnescapeString(e); d == "@" || d == "." {
				return d
			}
			return e
		})
	}
	if strings.Contains(s, "%") {
		s = tokenRe.ReplaceAllStringFunc(s, unescape)
	}
	if strings.Contains(s, "\\@") {
		s = strings.ReplaceAll(s, "\\@", "@")
	}
	if strings.ContainsAny(s, "([{") {
		s = atRe.ReplaceAllString(s, "@")
		s = dotRe.ReplaceAllString(s, ".")
	}
	if strings.Contains(s, "=?") {
		s = wordRe.ReplaceAllStringFunc(s, func(w string) string {
			if d, err := words.DecodeHeader(w); err == nil && strings.Contains(d, "@") {
				return d
			}
			return w
		})
	}
	return s
}

var (
	// entityRe matches the HTML character references for @ and the point.
	entityRe = regexp.MustCompile(`(?i)&(?:#0*64|#x0*40|commat|#0*46|#x0*2e|period);?`)
	tokenRe  = regexp.MustCompile(`[^\s<>"'(),;]*%[^\s<>"'(),;]*`)
	pctRe    = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	atRe     = regexp.MustCompile(`(?i)\s*[(\[{]\s*at\s*[)\]}]\s*`)
	dotRe    = regexp.MustCompile(`(?i)\s*[(\[{]\s*dot\s*[)\]}]\s*`)
)

// unescape decodes, in a word that holds an @ once decoded, the percent
// escapes of characters an address is written with, up to three times, so
// %2540 reads as @ too. A word with no @ in it stays as it was.
func unescape(w string) string {
	d := w
	for range 4 {
		next := pctRe.ReplaceAllStringFunc(d, func(e string) string {
			b, err := strconv.ParseUint(e[1:], 16, 8)
			if err != nil {
				return e
			}
			c := byte(b)
			if c == '%' || c == '@' || c == '.' || c == '-' || c == '_' || c == '+' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' {
				return string(c)
			}
			return e
		})
		if next == d {
			break
		}
		d = next
	}
	if !strings.Contains(d, "@") {
		return w
	}
	return d
}

// invisible are format characters, such as zero-width spaces and
// direction marks, which split an address for a pattern but not for a
// reader.
func invisible(r rune) bool { return unicode.Is(unicode.Cf, r) }

// Err is Text for an error, nil safe.
func Err(err error) string {
	if err == nil {
		return ""
	}
	return Text(err.Error())
}
