package relay

import (
	"bytes"
	"net/mail"
	"net/textproto"
	"strings"
)

// EdgeDMARCPass reports whether the topmost Authentication-Results header
// of raw was written by the edge named authserv, no lower header claims that
// authserv-id (RFC 8601 section 5), and it says dmarc=pass for domain. It
// returns that header's value, unfolded. It reads the header the same way
// the relay does: comments are dropped and a ";" inside a comment or a
// quoted string does not start a new result, and the domains are compared
// in their ASCII form, so a UTF-8 From matches a header.from in punycode.
func EdgeDMARCPass(raw []byte, authserv, domain string) (string, bool) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", false
	}
	vals := textproto.MIMEHeader(m.Header).Values("Authentication-Results")
	authserv = strings.ToLower(authserv)
	if len(vals) == 0 || authServID(vals[0]) != authserv {
		return "", false
	}
	for _, v := range vals[1:] {
		if authServID(v) == authserv {
			return "", false
		}
	}
	want := asciiDomain(strings.ToLower(domain))
	parts := resinfos(strings.ToLower(vals[0]))
	for _, p := range parts[1:] {
		v, ok := strings.CutPrefix(strings.TrimSpace(p), "dmarc=")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 || f[0] != "pass" {
			return "", false
		}
		for _, w := range f[1:] {
			if hf, ok := strings.CutPrefix(w, "header.from="); ok && want != "" && asciiDomain(strings.Trim(hf, `"`)) == want {
				return strings.Join(strings.Fields(vals[0]), " "), true
			}
		}
		return "", false
	}
	return "", false
}
