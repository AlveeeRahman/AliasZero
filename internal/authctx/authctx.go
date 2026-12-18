// Package authctx carries the authentication result of an incoming message
// from the relay to the direct sender inside the forward itself, so a
// forward that waits in the outgoing queue keeps it. The sender takes the
// field out before signing and seals the result into an ARC set (RFC 8617),
// so it never leaves the server.
package authctx

import (
	"bytes"
	"strings"
)

// Header is the private field the relay adds to a forward.
const Header = "X-AliasZero-Auth-Results"

// maxLen bounds the carried value. An Authentication-Results value from the
// receiving edge is a few hundred bytes.
const maxLen = 2000

// Clean returns v, an Authentication-Results value that begins with its
// authserv-id ("mx.example; dkim=pass ..."), on one line with single
// spaces, or "" when it is empty, too long or does not start with an id.
func Clean(v string) string {
	v = strings.Join(strings.FieldsFunc(v, func(r rune) bool { return r <= ' ' || r == 0x7f }), " ")
	id, _, ok := strings.Cut(v, ";")
	if v == "" || len(v) > maxLen || !ok || strings.TrimSpace(id) == "" {
		return ""
	}
	return v
}

// Take removes every Header field from the header block of raw and returns
// the cleaned value of the first one with the rest of the message, which is
// otherwise unchanged. Lines may end in CRLF or LF.
func Take(raw []byte) (string, []byte) {
	prefix := strings.ToLower(Header) + ":"
	var out bytes.Buffer
	var value strings.Builder
	dropping, taken, rest := false, 0, 0
	for _, line := range bytes.SplitAfter(raw, []byte("\n")) {
		rest += len(line)
		if t := bytes.TrimRight(line, "\r\n"); len(t) == 0 {
			out.Write(line)
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !dropping {
				out.Write(line)
			} else if taken == 1 {
				value.Write(line)
			}
			continue
		}
		dropping = strings.HasPrefix(strings.ToLower(string(line)), prefix)
		if !dropping {
			out.Write(line)
			continue
		}
		taken++
		if taken == 1 {
			value.Write(line[len(prefix):])
		}
	}
	if taken == 0 {
		return "", raw
	}
	out.Write(raw[min(rest, len(raw)):])
	return Clean(value.String()), out.Bytes()
}
