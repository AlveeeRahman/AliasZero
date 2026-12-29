// Package redact keeps personal data and reply tokens out of logs.
//
// Logs end up in journald, in support tickets and in screenshots. A reply
// token in a log line is half of what it takes to answer as support, and an
// address in a log line is personal data the customer never agreed to share.
package redact

import (
	"bytes"
	"encoding/base64"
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
	if len(s) >= 16 {
		s = b64Re.ReplaceAllStringFunc(s, unbase64)
	}
	if strings.ContainsFunc(s, invisible) {
		s = strings.Map(func(r rune) rune {
			if invisible(r) {
				return -1
			}
			return r
		}, s)
	}
	if strings.Contains(s, "&") {
		s = entityRe.ReplaceAllStringFunc(s, func(e string) string {
			// &amp;#64; is &#64; written once more.
			ref := strings.ToLower(e[1:])
			for strings.HasPrefix(ref, "amp;") {
				ref = ref[4:]
			}
			d := html.UnescapeString("&" + ref)
			if r := sign(d); r != "" {
				return r
			}
			return e
		})
	}
	if strings.ContainsAny(s, "\uff20\ufe6b\uff0e\ufe52") {
		s = width.Fold.String(strings.NewReplacer("\ufe6b", "@", "\ufe52", ".").Replace(s))
	}
	if strings.Contains(s, "%") {
		s = tokenRe.ReplaceAllStringFunc(s, unescape)
	}
	if strings.Contains(s, "=") {
		s = qpRe.ReplaceAllStringFunc(s, func(w string) string {
			// Quoted-printable (RFC 2045 section 6.7) writes @ as =40.
			d := qpEsc.ReplaceAllStringFunc(w, func(e string) string {
				if b, err := strconv.ParseUint(e[1:], 16, 8); err == nil && addrByte(byte(b)) {
					return string(rune(b))
				}
				return e
			})
			if strings.Contains(d, "@") {
				return d
			}
			return w
		})
	}
	if strings.Contains(s, "@") {
		s = spacedRe.ReplaceAllString(s, "$1@$2")
	}
	if strings.Contains(strings.ToLower(s), " dot ") {
		s = wordsRe.ReplaceAllStringFunc(s, func(w string) string {
			m := wordsRe.FindStringSubmatch(w)
			return m[1] + "@" + dotWordRe.ReplaceAllString(m[2], ".")
		})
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
	// entityRe matches an HTML character reference, also one whose & was
	// written as &amp; again. sign then tells whether it stands for @ or the
	// point, full width included.
	entityRe = regexp.MustCompile(`(?i)&(?:amp;){0,3}(?:#[0-9]{1,7}|#x[0-9a-f]{1,6}|commat|period);?`)
	// b64Re matches a word that may be an address in base64, as SMTP AUTH
	// and some error lines echo it (RFC 4648 sections 4 and 5).
	b64Re = regexp.MustCompile(`[A-Za-z0-9+/_\-]{16,}={0,2}`)
	// qpRe matches a word with a quoted-printable =40 in it.
	qpRe  = regexp.MustCompile(`[^\s<>"'(),;]*=(?i:40)[^\s<>"'(),;]*`)
	qpEsc = regexp.MustCompile(`=[0-9A-Fa-f]{2}`)
	// spacedRe matches an @ with spaces around it, between a name and a
	// domain.
	spacedRe = regexp.MustCompile(`([\p{L}\p{N}._%+\-]) *@ *([\p{L}\p{N}\-]+\.\p{L})`)
	// wordsRe matches an address written out in words: name at domain dot
	// test.
	wordsRe   = regexp.MustCompile(`(?i)([\p{L}\p{N}._%+\-]+)\s+at\s+([\p{L}\p{N}\-]+(?:\s+dot\s+[\p{L}\p{N}\-]+)+)`)
	dotWordRe = regexp.MustCompile(`(?i)\s+dot\s+`)
	tokenRe   = regexp.MustCompile(`[^\s<>"'(),;]*%[^\s<>"'(),;]*`)
	pctRunRe  = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2})+`)
	atRe      = regexp.MustCompile(`(?i)\s*[(\[{]\s*at\s*[)\]}]\s*`)
	dotRe     = regexp.MustCompile(`(?i)\s*[(\[{]\s*dot\s*[)\]}]\s*`)
)

// sign is "@" or "." when s is one of the characters that read as those,
// full width and small forms included, and otherwise "".
func sign(s string) string {
	switch s {
	case "@", "\uff20", "\ufe6b":
		return "@"
	case ".", "\uff0e", "\ufe52":
		return "."
	}
	return ""
}

func addrByte(c byte) bool {
	return c == '%' || c == '@' || c == '.' || c == '-' || c == '_' || c == '+' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// unbase64 is, for a base64 word that holds an address, the addresses in
// it, so they are masked. Nothing else of it is kept: such a word may also
// hold a password, as SMTP AUTH PLAIN does (RFC 4616). Any other word stays
// as it was.
func unbase64(w string) string {
	if len(w) > 4096 {
		return w
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(w)
		if err != nil || !bytes.Contains(b, []byte("@")) {
			continue
		}
		if found := emailRe.FindAllString(strings.ToValidUTF8(string(b), " "), 8); len(found) > 0 {
			return strings.Join(found, " ")
		}
	}
	return w
}

// unescape decodes, in a word that holds an @ once decoded, the percent
// escapes of characters an address is written with, up to three times, so
// %2540 reads as @ too, and UTF-8 escapes of a full-width @ or point. A
// word with no @ in it stays as it was.
func unescape(w string) string {
	d := w
	for range 4 {
		next := pctRunRe.ReplaceAllStringFunc(d, func(run string) string {
			var raw []byte
			for i := 0; i+2 < len(run); i += 3 {
				b, _ := strconv.ParseUint(run[i+1:i+3], 16, 8)
				raw = append(raw, byte(b))
			}
			var o strings.Builder
			for i := 0; i < len(raw); {
				r, n := utf8.DecodeRune(raw[i:])
				switch {
				case r < utf8.RuneSelf && addrByte(raw[i]):
					o.WriteByte(raw[i])
				case n > 1 && r != utf8.RuneError && sign(string(r)) != "":
					o.WriteString(sign(string(r)))
				default:
					o.WriteString(run[3*i : 3*(i+n)])
				}
				i += n
			}
			return o.String()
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
