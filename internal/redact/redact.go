// Package redact keeps personal data and reply tokens out of logs.
//
// Logs end up in journald, in support tickets and in screenshots. A reply
// token in a log line is half of what it takes to answer as support, and an
// address in a log line is personal data the customer never agreed to share.
package redact

import (
	"mime"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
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
// the pattern is found first: invisible characters are taken out, %40 is
// read as @, and an encoded word that holds an @ is decoded.
func Text(s string) string {
	if strings.ContainsFunc(s, invisible) {
		s = strings.Map(func(r rune) rune {
			if invisible(r) {
				return -1
			}
			return r
		}, s)
	}
	if strings.Contains(s, "%40") {
		s = pct40.ReplaceAllString(s, "@")
	}
	if strings.Contains(s, "=?") {
		s = wordRe.ReplaceAllStringFunc(s, func(w string) string {
			if d, err := words.DecodeHeader(w); err == nil && strings.Contains(d, "@") {
				return d
			}
			return w
		})
	}
	return emailRe.ReplaceAllStringFunc(s, Email)
}

var pct40 = regexp.MustCompile(`%40`)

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
