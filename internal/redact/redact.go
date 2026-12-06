// Package redact keeps personal data and reply tokens out of logs.
//
// Logs end up in journald, in support tickets and in screenshots. A reply
// token in a log line is half of what it takes to answer as support, and an
// address in a log line is personal data the customer never agreed to share.
package redact

import (
	"regexp"
	"strings"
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

// emailRe matches an address with a quoted or Unicode local part and a
// Unicode domain too, as SMTPUTF8 servers echo them.
var emailRe = regexp.MustCompile(`(?:"[^"\r\n@]*"|[\p{L}\p{N}._%+\-]+)@[\p{L}\p{N}.\-]+\.\p{L}[\p{L}\p{N}\-]+`)

// Text masks every address in s, for example an SMTP error that echoes the
// recipient. Reply addresses lose their token too.
func Text(s string) string {
	return emailRe.ReplaceAllStringFunc(s, Email)
}

// Err is Text for an error, nil safe.
func Err(err error) string {
	if err == nil {
		return ""
	}
	return Text(err.Error())
}
