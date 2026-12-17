// Package mimefix makes a message fit the SMTP server it is sent to. RFC
// 5322 section 2.1.1 limits a line to 998 characters, and a server that
// does not offer 8BITMIME (RFC 6152) may only be sent 7-bit data. Fix
// re-encodes the parts that break either rule as quoted-printable (text)
// or base64 (anything else), and leaves every other part as it is.
package mimefix

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
)

// MaxLine is the longest line RFC 5322 allows, without its CRLF.
const MaxLine = 998

// maxDepth is how deep nested parts are followed.
const maxDepth = 20

// MaxParts bounds how many parts one message may have, at every depth
// together. A 25 MiB message can hold hundreds of thousands of tiny parts,
// and fixing each one costs buffers and a header map, gigabytes in all.
// Past the bound the message is sent as it is: Fix only ever helps a
// message along, and no real mail has that many parts.
const MaxParts = 1000

// Fix returns raw, which must use CRLF line ends, ready for a server.
// eightBitOK says whether the server offered 8BITMIME. changed reports
// whether anything was re-encoded. Signed and encrypted parts are never
// touched, because re-encoding them would break the signature.
func Fix(raw []byte, eightBitOK bool) (out []byte, changed bool) {
	if !needs(raw, eightBitOK) {
		return raw, false
	}
	head, body, ok := split(raw)
	if !ok {
		return raw, false
	}
	f := fixer{eightBitOK: eightBitOK}
	newHead, newBody := f.part(head, body, 0)
	if !f.changed || f.parts > MaxParts {
		return raw, false
	}
	if headerValue(newHead, "Mime-Version") == "" {
		newHead = append([]byte("MIME-Version: 1.0\r\n"), newHead...)
	}
	return append(append(newHead, "\r\n"...), newBody...), true
}

type fixer struct {
	eightBitOK bool
	changed    bool
	parts      int // parts seen, see MaxParts
}

// needs reports whether b has a line too long or, for a 7-bit server, a
// byte above 127.
func needs(b []byte, eightBitOK bool) bool {
	n := 0
	for _, c := range b {
		switch {
		case c == '\n':
			n = 0
			continue
		case c >= 0x80 && !eightBitOK:
			return true
		}
		if c != '\r' {
			n++
			if n > MaxLine {
				return true
			}
		}
	}
	return false
}

// split cuts a part into its header, ending in CRLF, and its body.
func split(b []byte) (head, body []byte, ok bool) {
	if bytes.HasPrefix(b, []byte("\r\n")) {
		return nil, b[2:], true
	}
	i := bytes.Index(b, []byte("\r\n\r\n"))
	if i < 0 {
		return nil, nil, false
	}
	return b[:i+2], b[i+4:], true
}

func headerValue(head []byte, name string) string {
	// A small buffer for a small header: the default 4 KiB for each of many
	// tiny parts adds up.
	size := min(max(len(head)+2, 16), 4096)
	r := textproto.NewReader(bufio.NewReaderSize(bytes.NewReader(append(append([]byte(nil), head...), "\r\n"...)), size))
	h, err := r.ReadMIMEHeader()
	if err != nil && len(h) == 0 {
		return ""
	}
	return h.Get(name)
}

func (f *fixer) part(head, body []byte, depth int) ([]byte, []byte) {
	if f.parts++; f.parts > MaxParts {
		return head, body
	}
	ct := headerValue(head, "Content-Type")
	mt, params, err := mime.ParseMediaType(ct)
	if ct == "" || err != nil {
		mt, params = "text/plain", nil
	}
	mt = strings.ToLower(mt)
	switch {
	case mt == "multipart/signed", mt == "multipart/encrypted", mt == "application/pkcs7-mime", mt == "application/x-pkcs7-mime":
		return head, body
	case strings.HasPrefix(mt, "multipart/"):
		if params["boundary"] == "" || depth >= maxDepth {
			return head, body
		}
		return head, f.multipart(body, params["boundary"], depth)
	case mt == "message/rfc822" || mt == "message/global":
		if depth >= maxDepth || !needs(body, f.eightBitOK) {
			return head, body
		}
		h, b, ok := split(body)
		if !ok {
			return head, body
		}
		before := f.changed
		h, b = f.part(h, b, depth+1)
		if f.changed == before {
			return head, body
		}
		return setCTE(head, "7bit"), append(append(h, "\r\n"...), b...)
	}
	if !needs(body, f.eightBitOK) {
		return head, body
	}
	decoded, ok := decode(body, headerValue(head, "Content-Transfer-Encoding"))
	if !ok {
		return head, body
	}
	f.changed = true
	if strings.HasPrefix(mt, "text/") {
		return setCTE(head, "quoted-printable"), encodeQP(decoded)
	}
	return setCTE(head, "base64"), encodeBase64(decoded)
}

// multipart fixes each part between the boundaries. A preamble or epilogue
// that breaks the rules is dropped, since mail apps never show them.
func (f *fixer) multipart(body []byte, boundary string, depth int) []byte {
	delim := []byte("--" + boundary)
	lines := bytes.SplitAfter(body, []byte("\r\n"))
	var out bytes.Buffer
	var cur []byte
	inPart, done := false, false
	flush := func() {
		if !inPart {
			if needs(cur, f.eightBitOK) {
				cur, f.changed = nil, true
			}
			out.Write(cur)
			cur = nil
			return
		}
		p := bytes.TrimSuffix(cur, []byte("\r\n")) // the CRLF before a boundary belongs to it
		h, b, ok := split(p)
		if ok {
			h, b = f.part(h, b, depth+1)
			out.Write(h)
			out.WriteString("\r\n")
			out.Write(b)
		} else {
			out.Write(p)
		}
		if len(p) < len(cur) {
			out.WriteString("\r\n")
		}
		cur = nil
	}
	for _, l := range lines {
		t := bytes.TrimRight(l, " \t\r\n")
		if !done && bytes.HasPrefix(t, delim) {
			rest := t[len(delim):]
			if len(rest) == 0 || bytes.Equal(rest, []byte("--")) {
				flush()
				out.Write(l)
				inPart = len(rest) == 0
				done = !inPart
				continue
			}
		}
		cur = append(cur, l...)
	}
	inPart = inPart && !done
	flush()
	return out.Bytes()
}

// decode undoes a part's transfer encoding. 7bit, 8bit, binary and none
// are returned as they are.
func decode(body []byte, cte string) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "", "7bit", "8bit", "binary":
		return body, true
	case "quoted-printable":
		b, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		return b, err == nil
	case "base64":
		clean := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, body)
		b, err := base64.StdEncoding.DecodeString(string(clean))
		return b, err == nil
	}
	return nil, false
}

func encodeQP(b []byte) []byte {
	var out bytes.Buffer
	w := quotedprintable.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}

func encodeBase64(b []byte) []byte {
	s := base64.StdEncoding.EncodeToString(b)
	var out bytes.Buffer
	for len(s) > 76 {
		out.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	if s != "" {
		out.WriteString(s + "\r\n")
	}
	return out.Bytes()
}

// setCTE replaces every Content-Transfer-Encoding field in head, folded
// lines included, with one that says enc.
func setCTE(head []byte, enc string) []byte {
	var out bytes.Buffer
	skip := false
	for _, l := range bytes.SplitAfter(head, []byte("\r\n")) {
		if len(l) == 0 {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			if !skip {
				out.Write(l)
			}
			continue
		}
		name, _, _ := bytes.Cut(l, []byte(":"))
		skip = strings.EqualFold(strings.TrimSpace(string(name)), "Content-Transfer-Encoding")
		if !skip {
			out.Write(l)
		}
	}
	out.WriteString("Content-Transfer-Encoding: " + enc + "\r\n")
	return out.Bytes()
}
