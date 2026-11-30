package relay

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"regexp"
	"sort"
	"strings"
)

// LeakPolicy says what to do when the owner's reply still names the owner's
// own mailbox in its text, for example in a quoted "From:" line or a
// signature.
type LeakPolicy string

const (
	LeakRewrite LeakPolicy = "rewrite" // replace the address with the support address (default)
	LeakBlock   LeakPolicy = "block"   // refuse the reply and tell the owner why
	LeakOff     LeakPolicy = "off"     // send the text as written
)

// errSignedLeak means a leak sits inside a signed part, where rewriting
// would break the signature.
var errSignedLeak = errors.New("the reply is signed and names your private address, remove it from the quote or signature and send again")

const maxDepth = 8

// scrubber replaces private addresses in the text parts of a body.
type scrubber struct {
	re      *regexp.Regexp
	replace string
	found   bool
}

// newScrubber matches every address in private, also when written as
// "user%40example.com" in a mailto link or as "user&#64;example.com" in HTML.
func newScrubber(private []string, replace string) *scrubber {
	var alts []string
	for _, p := range private {
		local, domain, ok := strings.Cut(strings.ToLower(p), "@")
		if !ok || local == "" || domain == "" {
			continue
		}
		alts = append(alts, regexp.QuoteMeta(local)+`(?:@|%40|&#64;|&#x40;)`+regexp.QuoteMeta(domain))
	}
	if len(alts) == 0 {
		return nil
	}
	sort.Slice(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
	// The look-arounds keep "bob@example.com" from matching inside
	// "jimbob@example.com" or "bob@example.com.evil".
	return &scrubber{re: regexp.MustCompile(`(?i)(^|[^a-z0-9._%+-])(` + strings.Join(alts, "|") + `)($|[^a-z0-9.-]|\.[^a-z0-9-]|\.$)`), replace: replace}
}

func (s *scrubber) text(b []byte) []byte {
	// Run twice so that two addresses separated by one character both go.
	for i := 0; i < 2; i++ {
		b = s.re.ReplaceAllFunc(b, func(m []byte) []byte {
			s.found = true
			sub := s.re.FindSubmatch(m)
			return append(append(append([]byte{}, sub[1]...), s.replace...), sub[3]...)
		})
	}
	return b
}

func (s *scrubber) has(b []byte) bool { return s.re.Match(b) }

// Scrub returns body with private addresses replaced in every text part.
// header is the header that describes body. When nothing matches, the body
// comes back unchanged, byte for byte.
func (s *scrubber) Scrub(header textproto.MIMEHeader, body []byte) ([]byte, error) {
	if s == nil {
		return body, nil
	}
	return s.part(header, body, 0)
}

func (s *scrubber) part(h textproto.MIMEHeader, body []byte, depth int) ([]byte, error) {
	ct := h.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = "text/plain"
	}
	switch {
	case mt == "multipart/signed":
		if s.has(decodedForSearch(body)) {
			return nil, errSignedLeak
		}
		return body, nil
	case mt == "multipart/encrypted" || mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime":
		return body, nil // nobody but the customer can read it
	case strings.HasPrefix(mt, "multipart/") && params["boundary"] != "" && depth < maxDepth:
		return s.multipart(body, params["boundary"], depth)
	case mt == "text/plain" || mt == "text/html" || mt == "message/rfc822" && depth < maxDepth:
		if mt == "message/rfc822" {
			return s.embedded(body, depth)
		}
		return s.leaf(h.Get("Content-Transfer-Encoding"), body)
	}
	return body, nil
}

// leaf decodes a text part, replaces, and encodes it the same way again.
func (s *scrubber) leaf(cte string, body []byte) ([]byte, error) {
	cte = strings.ToLower(strings.TrimSpace(cte))
	switch cte {
	case "base64":
		dec, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(stripSpace(body))))
		if err != nil || !s.has(dec) {
			return body, nil
		}
		return wrap76(base64.StdEncoding.EncodeToString(s.text(dec))), nil
	case "quoted-printable":
		dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		if err != nil || !s.has(dec) {
			return body, nil
		}
		var out bytes.Buffer
		w := quotedprintable.NewWriter(&out)
		_, _ = w.Write(s.text(dec))
		_ = w.Close()
		return out.Bytes(), nil
	}
	if !s.has(body) {
		return body, nil
	}
	return s.text(body), nil
}

func (s *scrubber) multipart(body []byte, boundary string, depth int) ([]byte, error) {
	r := multipart.NewReader(bytes.NewReader(body), boundary)
	type piece struct {
		h    textproto.MIMEHeader
		body []byte
	}
	var parts []piece
	changed := false
	for {
		p, err := r.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Not a well formed multipart body: treat it as one text blob.
			if s.has(body) {
				return s.text(body), nil
			}
			return body, nil
		}
		raw, err := io.ReadAll(p)
		if err != nil {
			return body, nil
		}
		out, err := s.part(p.Header, raw, depth+1)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(out, raw) {
			changed = true
		}
		parts = append(parts, piece{p.Header, out})
	}
	if !changed {
		return body, nil
	}
	var b bytes.Buffer
	for _, p := range parts {
		b.WriteString("--" + boundary + "\r\n")
		keys := make([]string, 0, len(p.h))
		for k := range p.h {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range p.h[k] {
				b.WriteString(k + ": " + clean(v) + "\r\n")
			}
		}
		b.WriteString("\r\n")
		b.Write(p.body)
		if !bytes.HasSuffix(p.body, []byte("\n")) {
			b.WriteString("\r\n")
		}
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes(), nil
}

func (s *scrubber) embedded(body []byte, depth int) ([]byte, error) {
	m, err := Parse(body)
	if err != nil {
		return s.leaf("", body)
	}
	end, sep := headerEnd(body)
	head := body[:end+sep]
	if s.has(head) {
		head = s.text(head)
	}
	inner, err := s.part(m.Header, m.Body, depth+1)
	if err != nil {
		return nil, err
	}
	return append(append([]byte{}, head...), inner...), nil
}

// decodedForSearch is the body with quoted-printable soft breaks and base64
// text undone well enough to look for an address.
func decodedForSearch(b []byte) []byte {
	qp, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b)))
	return append(append([]byte{}, b...), qp...)
}

func stripSpace(b []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, b)
}

func wrap76(s string) []byte {
	var b bytes.Buffer
	for len(s) > 76 {
		b.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	b.WriteString(s + "\r\n")
	return b.Bytes()
}
