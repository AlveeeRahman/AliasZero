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
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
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
var errSignedLeak = errors.New("the reply is signed and its signed text names your private address, or your name in a quote line, remove it from the quote or signature and send again")

// errSignedCert means the S/MIME signature itself carries the owner's
// certificate, which names the owner's private address.
var errSignedCert = errors.New("the reply is S/MIME signed and the certificate in the signature names your private address, send it again without signing")

const maxDepth = 8

// scrubber replaces private addresses, and the owner's name where it labels
// an address, in every part of a body that a mail app shows or opens as text.
type scrubber struct {
	re          *regexp.Regexp   // every private address
	signedRe    *regexp.Regexp   // addresses that must not appear in a signed part
	names       []*regexp.Regexp // the owner's name where it labels an address
	replace     string
	replaceName string
	found       bool
}

// addrRegexp matches every address in list, also when written as
// "user%40example.com" in a mailto link or as "user&#64;example.com" in HTML.
func addrRegexp(list []string) *regexp.Regexp {
	var alts []string
	for _, p := range list {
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
	return regexp.MustCompile(`(?i)(^|[^a-z0-9._%+-])(` + strings.Join(alts, "|") + `)($|[^a-z0-9.-]|\.[^a-z0-9-]|\.$)`)
}

func newScrubber(private []string, replace string) *scrubber {
	re := addrRegexp(private)
	if re == nil {
		return nil
	}
	return &scrubber{re: re, signedRe: re, replace: replace}
}

// signedOnly narrows the addresses that make a signed part refused. Other
// private addresses, such as the conversation's own reply address, are still
// rewritten in unsigned parts but may stay in a signed one.
func (s *scrubber) signedOnly(list []string) {
	s.signedRe = addrRegexp(list)
}

// withNames also rewrites the owner's display names where a mail app writes
// them next to an address: "Name <address>", "Name wrote:", a quoted
// "From: Name" line, a calendar CN= and a vCard FN line. A name the owner
// types anywhere else goes out as written.
func (s *scrubber) withNames(names []string, replaceName string) {
	var alts []string
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.Join(strings.Fields(strings.Trim(n, `"' `)), " ")
		key := strings.ToLower(n)
		if len([]rune(n)) < 2 || strings.Contains(n, "@") || seen[key] || strings.EqualFold(n, replaceName) || !strings.ContainsFunc(n, unicode.IsLetter) {
			continue
		}
		seen[key] = true
		words := strings.Fields(n)
		for i, w := range words {
			words[i] = regexp.QuoteMeta(w)
		}
		alts = append(alts, strings.Join(words, `\s+`))
	}
	if len(alts) == 0 {
		return
	}
	sort.Slice(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
	name := `(` + strings.Join(alts, "|") + `)`
	s.replaceName = replaceName
	// Every pattern has five groups: before, open quote, name, close quote,
	// after. Only the name is replaced.
	s.names = []*regexp.Regexp{
		// "Name" <address> and Name &lt;address&gt;, whatever the address is
		// by now: a private one already reads as the support address.
		regexp.MustCompile(`(?i)(^|[^\pL\pN])("?)` + name + `("?)(\s*(?:<|&lt;|&#60;)\s*(?:mailto:)?[^\s<>@]+(?:@|%40|&#64;)[^\s<>]+?\s*(?:>|&gt;|&#62;))`),
		regexp.MustCompile(`(?i)(^|[^\pL\pN])()` + name + `()(\s+wrote:)`),
		regexp.MustCompile(`(?i)((?:^|[\r\n>])[ \t>]*(?:\*\*|<b>|<strong>)?From:(?:\*\*|</b>|</strong>)?[ \t]*)()` + name + `()([ \t]*(?:$|[\r\n<\[]))`),
		regexp.MustCompile(`(?i)(CN=)("?)` + name + `("?)([:;])`),
		regexp.MustCompile(`(?i)((?:^|\n)FN(?:;[^:\r\n]*)?:)()` + name + `()([ \t]*(?:\r?\n|$))`),
	}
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
	for _, re := range s.names {
		b = re.ReplaceAllFunc(b, func(m []byte) []byte {
			s.found = true
			sub := re.FindSubmatch(m)
			out := append([]byte{}, sub[1]...)
			out = append(out, sub[2]...)
			out = append(out, s.replaceName...)
			out = append(out, sub[4]...)
			return append(out, sub[5]...)
		})
	}
	return b
}

func (s *scrubber) has(b []byte) bool {
	if s.re.Match(b) {
		return true
	}
	for _, re := range s.names {
		if re.Match(b) {
			return true
		}
	}
	return false
}

// signedLeak reports whether text from a signed part names an owner address,
// or the owner's name where it labels an address.
func (s *scrubber) signedLeak(b []byte) bool {
	if s.signedRe != nil && s.signedRe.Match(b) {
		return true
	}
	for _, re := range s.names {
		if re.Match(b) {
			return true
		}
	}
	return false
}

// Scrub returns body with private addresses replaced in every text part.
// header is the header that describes body. When nothing matches, the body
// comes back unchanged, byte for byte.
func (s *scrubber) Scrub(header textproto.MIMEHeader, body []byte) ([]byte, error) {
	if s == nil {
		return body, nil
	}
	return s.part(header, body, 0)
}

// kind sorts a part by how it can be scrubbed. A mail app opens a part by its
// type and, for an attachment, often by its file name, so both count.
func kind(h textproto.MIMEHeader) (map[string]string, string) {
	ct := h.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mt, params = "text/plain", map[string]string{}
	}
	name := params["name"]
	if _, dp, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil && dp["filename"] != "" {
		name = dp["filename"]
	}
	ext := strings.ToLower(path.Ext(name))
	smime := mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime"
	switch {
	case mt == "multipart/signed":
		return params, "signed"
	case smime && strings.EqualFold(params["smime-type"], "signed-data"):
		return params, "signed" // opaque S/MIME signing: readable by anyone, cannot be changed
	case smime || mt == "multipart/encrypted":
		return params, "encrypted"
	case mt == "application/pkcs7-signature" || mt == "application/x-pkcs7-signature":
		return params, "certificate"
	case strings.HasPrefix(mt, "multipart/"):
		return params, "multipart"
	case mt == "message/rfc822" || mt == "message/global" || ext == ".eml":
		return params, "message"
	case mt == "text/calendar" || mt == "application/ics" || mt == "text/vcard" || mt == "text/x-vcard" || mt == "text/directory" || ext == ".ics" || ext == ".vcf":
		return params, "folded" // iCalendar and vCard fold long lines, which can split an address
	case strings.HasPrefix(mt, "text/") || ext == ".txt" || ext == ".htm" || ext == ".html":
		return params, "text"
	}
	return params, "other"
}

func (s *scrubber) part(h textproto.MIMEHeader, body []byte, depth int) ([]byte, error) {
	params, k := kind(h)
	cte := h.Get("Content-Transfer-Encoding")
	switch k {
	case "signed":
		if params["boundary"] != "" && s.certLeak(body, params["boundary"]) {
			return nil, errSignedCert
		}
		if s.signedLeak(flatten(h, body, 0)) {
			return nil, errSignedLeak
		}
		return body, nil
	case "encrypted":
		return body, nil // nobody but the customer can read it
	case "multipart":
		if params["boundary"] != "" && depth < maxDepth {
			return s.multipart(body, params["boundary"], depth)
		}
	case "message":
		if depth < maxDepth {
			dec, ok := decode(cte, body)
			if !ok {
				return body, nil
			}
			out, err := s.embedded(dec, depth)
			if err != nil || bytes.Equal(out, dec) {
				return body, err
			}
			return encode(cte, out), nil
		}
	case "folded":
		dec, ok := decode(cte, body)
		if !ok {
			return body, nil
		}
		flat := unfold(dec)
		if !s.has(flat) {
			return body, nil
		}
		return encode(cte, fold75(s.text(flat))), nil
	case "text":
		return s.leaf(cte, body)
	}
	return body, nil
}

// certLeak reports whether the signature part of a multipart/signed body is
// an S/MIME signature whose certificate names an owner address.
func (s *scrubber) certLeak(body []byte, boundary string) bool {
	r := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		p, err := r.NextRawPart()
		if err != nil {
			return false
		}
		raw, _ := io.ReadAll(p)
		if _, k := kind(p.Header); k == "certificate" {
			dec, _ := decode(p.Header.Get("Content-Transfer-Encoding"), raw)
			return s.signedRe != nil && s.signedRe.Match(dec)
		}
	}
}

// leaf decodes a text part, replaces, and encodes it the same way again.
func (s *scrubber) leaf(cte string, body []byte) ([]byte, error) {
	dec, ok := decode(cte, body)
	if !ok || !s.has(dec) {
		return body, nil
	}
	return encode(cte, s.text(dec)), nil
}

// decode undoes a Content-Transfer-Encoding. ok is false when the body is
// not valid in that encoding.
func decode(cte string, body []byte) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		dec, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(stripSpace(body))))
		return dec, err == nil
	case "quoted-printable":
		dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		return dec, err == nil
	}
	return body, true
}

func encode(cte string, b []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return wrap76(base64.StdEncoding.EncodeToString(b))
	case "quoted-printable":
		var out bytes.Buffer
		w := quotedprintable.NewWriter(&out)
		_, _ = w.Write(b)
		_ = w.Close()
		return out.Bytes()
	}
	return b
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
		h := p.Header
		if !bytes.Equal(out, raw) {
			changed = true
		}
		if hh := s.header(h); !equalHeader(hh, h) {
			// A file name can name the owner too, for example
			// "kaizoku@proton.me.vcf".
			h, changed = hh, true
		}
		parts = append(parts, piece{h, out})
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

// header rewrites private addresses in a part's own header values.
func (s *scrubber) header(h textproto.MIMEHeader) textproto.MIMEHeader {
	out := make(textproto.MIMEHeader, len(h))
	for k, vs := range h {
		for _, v := range vs {
			if s.re.MatchString(v) {
				v = string(s.text([]byte(v)))
			}
			out[k] = append(out[k], v)
		}
	}
	return out
}

func equalHeader(a, b textproto.MIMEHeader) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb := b[k]
		if len(va) != len(vb) {
			return false
		}
		for i := range va {
			if va[i] != vb[i] {
				return false
			}
		}
	}
	return true
}

func (s *scrubber) embedded(body []byte, depth int) ([]byte, error) {
	m, err := Parse(body)
	if err != nil {
		return s.leaf("", body)
	}
	end, sep := headerEnd(body)
	head := body[:end+sep]
	if flat := unfoldHeader(head); s.has(flat) {
		head = s.text(flat)
	}
	inner, err := s.part(m.Header, m.Body, depth+1)
	if err != nil {
		return nil, err
	}
	return append(append([]byte{}, head...), inner...), nil
}

// flatten is every part of a body, decoded and unfolded, joined for
// searching. It reads attachments of every type, because a signed part
// cannot be changed and so must not carry a leak anywhere.
func flatten(h textproto.MIMEHeader, body []byte, depth int) []byte {
	if depth > maxDepth {
		return body
	}
	params, k := kind(h)
	dec, ok := decode(h.Get("Content-Transfer-Encoding"), body)
	if !ok {
		dec = body
	}
	var out bytes.Buffer
	if depth > 0 {
		// A part's own header can carry a file name. At depth 0 h is the
		// whole reply's header, which names the owner as sender by design.
		for _, vs := range h {
			for _, v := range vs {
				out.WriteString(v + "\n")
			}
		}
	}
	switch {
	case (k == "multipart" || k == "signed") && params["boundary"] != "":
		r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			p, err := r.NextRawPart()
			if err != nil {
				if err != io.EOF {
					out.Write(unfold(dec))
				}
				break
			}
			raw, _ := io.ReadAll(p)
			out.Write(flatten(p.Header, raw, depth+1))
		}
	case k == "certificate":
		// Checked on its own by certLeak, so the error can say what to do.
	case k == "message":
		if m, err := Parse(dec); err == nil {
			end, sep := headerEnd(dec)
			out.Write(unfoldHeader(dec[:end+sep]))
			out.Write(flatten(m.Header, m.Body, depth+1))
		} else {
			out.Write(dec)
		}
	default:
		out.Write(unfold(dec))
	}
	out.WriteString("\n")
	return out.Bytes()
}

var (
	foldRe       = regexp.MustCompile(`\r?\n[ \t]`)
	headerFoldRe = regexp.MustCompile(`\r?\n([ \t])`)
)

// unfold joins iCalendar and vCard continuation lines (RFC 5545 section 3.1),
// where the one leading space or tab is removed.
func unfold(b []byte) []byte { return foldRe.ReplaceAll(b, nil) }

// unfoldHeader joins folded header lines (RFC 5322 section 2.2.3), keeping
// the space.
func unfoldHeader(b []byte) []byte { return headerFoldRe.ReplaceAll(b, []byte("$1")) }

// fold75 folds lines longer than 75 octets, as RFC 5545 and RFC 6350 ask,
// without splitting a UTF-8 character.
func fold75(b []byte) []byte {
	var out bytes.Buffer
	for _, l := range bytes.SplitAfter(b, []byte("\n")) {
		body := bytes.TrimRight(l, "\r\n")
		end := l[len(body):]
		limit := 75
		for len(body) > limit {
			cut := limit
			for cut > 1 && body[cut]&0xC0 == 0x80 {
				cut--
			}
			out.Write(body[:cut])
			out.WriteString("\r\n ")
			body = body[cut:]
			limit = 74 // the leading space counts on a continuation line
		}
		out.Write(body)
		out.Write(end)
	}
	return out.Bytes()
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
