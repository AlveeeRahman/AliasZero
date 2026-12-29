package relay

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"path"
	"regexp"
	"sort"
	"strconv"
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

// errPGPSigned means the reply carries an OpenPGP signature. It names the
// owner's key, which a key server ties to the owner's private address, and
// it can't be rewritten without breaking it.
var errPGPSigned = errors.New("the reply is PGP signed, and the signature names your key and with it your private address, send it again without signing")

// errUncheckable means the reply carries an attachment that names its sender
// in a form the relay can't rewrite: Outlook's winmail.dat, or a public key.
// errFileNamesOwner means an attached file carries a private address, for
// example in a PDF's or Word file's author field. The relay can't rewrite a
// file without breaking it, so the reply is refused and only the owner hears.
var errFileNamesOwner = errors.New("an attached file has your private address in it, for example in its author or properties, remove it from the file's properties or send the file another way")

var errUncheckable = errors.New("the reply has an attachment the relay can't check for your private address, such as winmail.dat from Outlook or a public key, send it again without it")

// errRightsProtected means the reply was sent with Outlook's Encrypt or Do
// Not Forward (Microsoft Purview Message Encryption). The locked message
// (message.rpmsg) can be opened only by the addresses Microsoft bound it
// to, here the reply address, so the customer could not read it, and the
// rights data names the owner's Microsoft account.
var errRightsProtected = errors.New("the reply is locked with Outlook's Encrypt or Do Not Forward, which only the reply address could open and which can name your Microsoft account, send it again without Encrypt")

// errUnreadable means part of the reply could not be decoded, so it can't be
// checked for the owner's address, and it is not sent unchecked.
var errUnreadable = errors.New("part of the reply could not be read, so it can't be checked for your private address, send it again as plain mail or without that attachment")

// errTooManyParts means the reply has more than MaxParts parts. Walking
// that many costs far more memory than the message is long, and no mail app
// makes such a reply.
var errTooManyParts = fmt.Errorf("the reply has more than %d parts, so it can't be checked for your private address, send it again with fewer attachments", MaxParts)

// MaxParts bounds how many MIME parts are read in one message, at every
// depth together. A 25 MiB message can hold millions of empty parts, and
// each costs a header map and buffers, so without a bound one message could
// use gigabytes. Real mail has a few dozen at most.
const MaxParts = 1000

// maxDepth is how deep parts may nest. An attached message costs two levels,
// one for the message and one for its body, so about nine forwards fit.
const maxDepth = 20

// scrubber replaces private addresses, and the owner's name where it labels
// an address, in every part of a body that a mail app shows or opens as text.
type scrubber struct {
	re          *regexp.Regexp // every private address
	signedRe    *regexp.Regexp // addresses that must not appear in a signed part
	names       []nameRule     // the owner's name where it labels an address
	bareName    *regexp.Regexp // the owner's name anywhere, for file names only
	cidRe       *regexp.Regexp // a Content-ID made under an owner's domain
	cidDomain   string
	replace     string
	replaceName string
	found       bool
	parts       int         // parts read so far, see MaxParts
	readHook    func(n int) // tests: called with the bytes read out of an attachment
	// fileBudget is what attachments of this reply may still unpack, see
	// fileNamesOwner.
	fileBudget    int
	fileBudgetSet bool
	// organizerRe finds the conversation's reply address as an invitation's
	// organizer, which an answer to an invitation names; organizer is the
	// customer it stands for. See withOrganizer.
	organizerRe *regexp.Regexp
	organizer   string
}

// nameRule rewrites the owner's name in one context. Every pattern has five
// groups: before, open quote, name, close quote, after. Only the name is
// replaced, by repl.
type nameRule struct {
	re   *regexp.Regexp
	repl string
}

// atForms are the ways an "@" is written in a mailto link, in HTML and in
// a percent-encoded URL.
const atForms = `(?:@|%40|&#0*64;|&#x0*40;|&commat;)`

// fileExts are extensions that may follow an address in a file name, such as
// "owner@example.com.vcf". Any other label after the domain makes it a
// different, longer domain.
const fileExts = `(?:vcf|ics|pdf|txt|asc|gpg|pgp|sig|eml|msg|htm|html|png|jpe?g|gif|zip|docx?|xlsx?|pptx?|csv|json|xml|key|p7s|pem|crt|cer)`

// addrRegexp matches every address in list, also when written as
// "user%40example.com" in a mailto link or as "user&#64;example.com" in HTML,
// with a sub-address such as "user+tag@example.com", and with its domain in
// either Unicode or punycode.
func addrRegexp(list []string) *regexp.Regexp {
	var alts []string
	for _, p := range list {
		local, domain, ok := strings.Cut(strings.ToLower(p), "@")
		if !ok || local == "" || domain == "" {
			continue
		}
		var doms []string
		for _, d := range domainForms(domain) {
			doms = append(doms, regexp.QuoteMeta(d))
		}
		sort.Slice(doms, func(i, j int) bool { return len(doms[i]) > len(doms[j]) })
		alts = append(alts, regexp.QuoteMeta(local)+`(?:\+[a-z0-9._%=-]*)?`+atForms+`(?:`+strings.Join(doms, "|")+`)`)
	}
	if len(alts) == 0 {
		return nil
	}
	sort.Slice(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
	// The look-arounds keep "bob@example.com" from matching inside
	// "jimbob@example.com" or "bob@example.com.evil". A percent escape such
	// as "mailto%3A" may come right before the address, and a file
	// extension right after it.
	return regexp.MustCompile(`(?i)(^|[^a-z0-9._%+-]|%[0-9a-f]{2})(` + strings.Join(alts, "|") + `)($|[^a-z0-9.-]|\.[^a-z0-9-]|\.$|\.` + fileExts + `(?:$|[^a-z0-9.-]|\.[^a-z0-9-]|\.$))`)
}

func newScrubber(private []string, replace string) *scrubber {
	re := addrRegexp(private)
	if re == nil {
		return nil
	}
	s := &scrubber{re: re, signedRe: re, replace: replace}
	// Thunderbird names inline images part1.x.y@<the sender's domain>, so
	// a Content-ID and the cid: link to it can name the owner's domain.
	_, own, _ := strings.Cut(strings.ToLower(replace), "@")
	var doms []string
	seen := map[string]bool{}
	for _, p := range private {
		_, d, ok := strings.Cut(strings.ToLower(p), "@")
		if !ok || d == "" || d == own {
			continue
		}
		for _, f := range domainForms(d) {
			if !seen[f] {
				seen[f] = true
				doms = append(doms, regexp.QuoteMeta(f))
			}
		}
	}
	if len(doms) > 0 && own != "" {
		sort.Slice(doms, func(i, j int) bool { return len(doms[i]) > len(doms[j]) })
		s.cidRe = regexp.MustCompile(`(?i)((?:cid:|<)[^\s"'<>@]+@)(` + strings.Join(doms, "|") + `)($|[^a-z0-9.-])`)
		s.cidDomain = own
	}
	return s
}

// signedOnly narrows the addresses that make a signed part refused. Other
// private addresses, such as the conversation's own reply address, are still
// rewritten in unsigned parts but may stay in a signed one.
func (s *scrubber) signedOnly(list []string) {
	s.signedRe = addrRegexp(list)
}

// Spaces between words of a name: any Unicode space, also written as an
// HTML entity, so "Name&nbsp;Surname" and a no-break space match too.
const (
	sp  = `(?:[\s\p{Zs}]|&nbsp;|&#0*160;|&#x0*a0;)`
	spT = `(?:[ \t\p{Zs}]|&nbsp;|&#0*160;|&#x0*a0;)` // the same without line breaks
)

// nameChar matches one character of a name, also when HTML writes it as an
// entity, such as "&eacute;" or "&#233;".
func nameChar(r rune) string {
	if r < 0x80 {
		return regexp.QuoteMeta(string(r))
	}
	alts := []string{regexp.QuoteMeta(string(r)), `&#0*` + strconv.Itoa(int(r)) + `;`, `&#x0*` + strconv.FormatInt(int64(r), 16) + `;`}
	for _, n := range entityNames[r] {
		alts = append(alts, `&`+n+`;`)
	}
	return `(?:` + strings.Join(alts, "|") + `)`
}

// withNames also rewrites the owner's display names where a mail app writes
// them next to an address: "Name <address>", "Name wrote:", a quoted
// "From: Name" line, a calendar CN=, a vCard FN or N line, and an
// attachment's file name. A name the owner types anywhere else goes out as
// written.
func (s *scrubber) withNames(names []string, replaceName string) {
	var alts, nAlts []string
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
			var b strings.Builder
			for _, r := range w {
				b.WriteString(nameChar(r))
			}
			words[i] = b.String()
		}
		alts = append(alts, strings.Join(words, sp+`+`))
		// vCard N is "Family;Given;Additional;Prefix;Suffix".
		if len(words) >= 2 {
			nAlts = append(nAlts, words[len(words)-1]+`;`+strings.Join(words[:len(words)-1], sp+`+`))
		}
	}
	if len(alts) == 0 {
		return
	}
	sort.Slice(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
	name := `(` + strings.Join(alts, "|") + `)`
	s.replaceName = replaceName
	tag := `(?:<[^<>\r\n]*>` + sp + `*)*`
	s.names = []nameRule{
		// "Name" <address> and Name &lt;address&gt;, whatever the address is
		// by now: a private one already reads as the support address. HTML
		// may wrap the address in a link, as Gmail and Outlook do:
		// Name &lt;<a href="mailto:address">address</a>&gt;
		{regexp.MustCompile(`(?i)(^|[^\pL\pN])("?)` + name + `("?)(` + sp + `*(?:<|&lt;|&#0*60;|&#x0*3c;)` + sp + `*` + tag + `(?:mailto:)?[^\s<>@]+` + atForms + `[^\s<>]+?` + sp + `*` + tag + `(?:>|&gt;|&#0*62;|&#x0*3e;))`), replaceName},
		{regexp.MustCompile(`(?i)(^|[^\pL\pN])()` + name + `()(` + sp + `+wrote:)`), replaceName},
		{regexp.MustCompile(`(?i)((?:^|[\r\n>])[ \t>]*(?:\*\*|<[^<>\r\n]*>)*From:(?:\*\*|<[^<>\r\n]*>|` + spT + `)*)()` + name + `()(` + spT + `*(?:$|[\r\n<\[]))`), replaceName},
		{regexp.MustCompile(`(?i)(CN=)("?)` + name + `("?)([:;])`), replaceName},
		{regexp.MustCompile(`(?i)((?:^|\n)FN(?:;[^:\r\n]*)?:)()` + name + `()([ \t]*(?:\r?\n|$))`), replaceName},
	}
	if len(nAlts) > 0 {
		sort.Slice(nAlts, func(i, j int) bool { return len(nAlts[i]) > len(nAlts[j]) })
		f := strings.Fields(replaceName)
		repl := replaceName
		if len(f) >= 2 {
			repl = f[len(f)-1] + ";" + strings.Join(f[:len(f)-1], " ")
		}
		s.names = append(s.names, nameRule{regexp.MustCompile(`(?i)((?:^|\n)N(?:;[^:\r\n]*)?:)()(` + strings.Join(nAlts, "|") + `)()(;|[ \t]*(?:\r?\n|$))`), repl})
	}
	s.bareName = regexp.MustCompile(`(?i)(^|[^\pL\pN])` + name + `($|[^\pL\pN])`)
}

// withOrganizer has a calendar part name the customer, not the reply
// address, as the organizer. The forward of an invitation names the reply
// address there, so that Accept answers the relay (RFC 5546 section 3.2.3:
// a REPLY repeats the ORGANIZER of the request).
func (s *scrubber) withOrganizer(replyAddr, customer string) {
	if replyAddr == "" || customer == "" || strings.ContainsAny(customer, "\r\n\";:,") {
		return
	}
	s.organizerRe = regexp.MustCompile(`(?im)^(ORGANIZER[;:].*?(?:mailto:|EMAIL="?))` + regexp.QuoteMeta(replyAddr) + `($|[^a-z0-9.@+_%-])`)
	s.organizer = customer
}

// calendarOrganizer is withOrganizer for one unfolded calendar part.
func (s *scrubber) calendarOrganizer(b []byte) ([]byte, bool) {
	if s.organizerRe == nil || !s.organizerRe.Match(b) {
		return b, false
	}
	for range 4 { // a line may name it as SENT-BY and EMAIL too
		b = s.organizerRe.ReplaceAll(b, []byte("${1}"+strings.ReplaceAll(s.organizer, "$", "$$")+"${2}"))
	}
	return b, true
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
	for _, n := range s.names {
		b = n.re.ReplaceAllFunc(b, func(m []byte) []byte {
			s.found = true
			sub := n.re.FindSubmatch(m)
			out := append([]byte{}, sub[1]...)
			out = append(out, sub[2]...)
			out = append(out, n.repl...)
			out = append(out, sub[4]...)
			return append(out, sub[5]...)
		})
	}
	// An address hidden by invisible characters, compatibility forms or a
	// bidi override, see scrub_fold.go.
	b = s.foldPass(b)
	// A Content-ID only names the owner's domain, not the mailbox, so it is
	// rewritten without counting as a leak.
	if s.cidRe != nil {
		b = s.cidRe.ReplaceAll(b, []byte("${1}"+s.cidDomain+"${3}"))
	}
	return b
}

func (s *scrubber) has(b []byte) bool {
	if s.plainHas(b) || s.foldHas(b) {
		return true
	}
	return s.cidRe != nil && s.cidRe.Match(b)
}

// signedLeak reports whether text from a signed part names an owner address,
// or the owner's name where it labels an address.
func (s *scrubber) signedLeak(b []byte) bool {
	views := [][]byte{b}
	if v, ok := foldText(b, nil, false); ok {
		views = append(views, v.text)
	}
	for _, t := range views {
		if s.signedRe != nil && s.signedRe.Match(t) {
			return true
		}
		for _, n := range s.names {
			if n.re.Match(t) {
				return true
			}
		}
	}
	return false
}

// fileName rewrites a private address, and the owner's name anywhere, in an
// attachment's file name or a Subject.
func (s *scrubber) fileName(v string) string {
	v = string(s.text([]byte(v)))
	if s.bareName != nil {
		for i := 0; i < 2; i++ {
			v = s.bareName.ReplaceAllStringFunc(v, func(m string) string {
				s.found = true
				sub := s.bareName.FindStringSubmatch(m)
				return sub[1] + s.replaceName + sub[3]
			})
		}
	}
	return v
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

// Header returns a copy of a reply's top-level header with private addresses
// and the owner's name rewritten in the values copied to the customer: the
// Subject and the file names in Content-Type and Content-Disposition.
func (s *scrubber) Header(h textproto.MIMEHeader) textproto.MIMEHeader {
	if s == nil {
		return h
	}
	out := make(textproto.MIMEHeader, len(h))
	for k, vs := range h {
		out[k] = vs
	}
	if vs := h.Values("Subject"); len(vs) > 0 {
		nv := make([]string, len(vs))
		for i, v := range vs {
			nv[i] = s.words(v)
		}
		out["Subject"] = nv
	}
	for _, k := range []string{"Content-Type", "Content-Disposition"} {
		if vs := h.Values(k); len(vs) > 0 {
			nv := make([]string, len(vs))
			for i, v := range vs {
				nv[i] = s.mediaHeader(v)
			}
			out[k] = nv
		}
	}
	return out
}

// words rewrites a header value whose text may be in RFC 2047 encoded words.
// When nothing matches, the value comes back unchanged.
func (s *scrubber) words(v string) string {
	dec := decodeWords(v)
	nv := s.fileName(dec)
	if nv == dec {
		return v
	}
	return encodeWords(nv)
}

// mediaHeader rewrites the file name in a Content-Type or
// Content-Disposition value. The name can be split by RFC 2231 or written
// in RFC 2047 encoded words, so it is read whole before it is matched.
func (s *scrubber) mediaHeader(v string) string {
	mt, params, err := mime.ParseMediaType(ext2231(v))
	if err != nil {
		if dec := decodeWords(v); s.has([]byte(dec)) {
			return string(s.text([]byte(dec)))
		}
		return v
	}
	changed := false
	for _, k := range []string{"name", "filename"} {
		if p, ok := params[k]; ok {
			dec := decodeWords(p)
			if nv := s.fileName(dec); nv != dec {
				params[k], changed = nv, true
			}
		}
	}
	for k, p := range params {
		if k != "name" && k != "filename" && s.has([]byte(p)) {
			params[k], changed = string(s.text([]byte(p))), true
		}
	}
	if !changed {
		return v
	}
	if out := mime.FormatMediaType(mt, params); out != "" {
		return out
	}
	return string(s.text([]byte(v)))
}

// kind sorts a part by how it can be scrubbed. A mail app opens a part by its
// type and, for an attachment, often by its file name, so both count.
func kind(h textproto.MIMEHeader) (map[string]string, string) {
	ct := h.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	mt, params, err := mime.ParseMediaType(ext2231(ct))
	if err != nil {
		mt, params = "text/plain", map[string]string{}
	}
	name := partName(h, params)
	ext := strings.ToLower(path.Ext(name))
	smime := mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime"
	switch {
	case mt == "multipart/signed" && strings.EqualFold(params["protocol"], "application/pgp-signature"), mt == "application/pgp-signature":
		return params, "pgp-signed"
	case mt == "application/x-microsoft-rpmsg-message" || ext == ".rpmsg":
		return params, "rights"
	case mt == "application/ms-tnef" || mt == "application/vnd.ms-tnef" || mt == "application/pgp-keys" || strings.EqualFold(name, "winmail.dat"):
		return params, "uncheckable"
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
	case "pgp-signed":
		return nil, errPGPSigned
	case "uncheckable":
		return nil, errUncheckable
	case "rights":
		return nil, errRightsProtected
	case "signed":
		if params["boundary"] != "" && s.certLeak(body, params["boundary"]) {
			return nil, errSignedCert
		}
		flat, ok := flattenAll(h, body, depth)
		if !ok {
			return nil, errUnreadable
		}
		if s.signedLeak(flat) {
			return nil, errSignedLeak
		}
		return body, nil
	case "encrypted":
		return body, nil // nobody but the customer can read it
	case "multipart":
		if params["boundary"] == "" || depth >= maxDepth {
			return nil, errUnreadable
		}
		return s.multipart(body, params["boundary"], depth)
	case "message":
		if depth >= maxDepth {
			return nil, errUnreadable
		}
		dec, ok := decode(cte, body)
		if !ok {
			return nil, errUnreadable
		}
		out, err := s.embedded(dec, depth)
		if err != nil || bytes.Equal(out, dec) {
			return body, err
		}
		return encode(cte, body, out), nil
	case "folded":
		dec, ok := decode(cte, body)
		if !ok {
			return nil, errUnreadable
		}
		text, back, ok := toUTF8(params["charset"], dec)
		if !ok {
			return nil, errUnreadable
		}
		flat := unfold(text)
		if s.base64Leak(flat) {
			return nil, encodedLeak{}
		}
		flat, organizer := s.calendarOrganizer(flat)
		if !s.has(flat) && !organizer {
			return body, nil
		}
		if s.has(flat) {
			flat = s.text(flat)
		}
		return encode(cte, body, back(fold75(flat))), nil
	case "text":
		mt, _, _ := mime.ParseMediaType(ext2231(h.Get("Content-Type")))
		return s.leaf(params, cte, body, isHTML(mt, partName(h, params)))
	case "other":
		// A public key saved under another type still names its owner.
		if dec, ok := decode(cte, body); ok && bytes.Contains(dec, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
			return nil, errUncheckable
		} else if ok && s.fileNamesOwner(dec) {
			return nil, fileLeak{partName(h, params)}
		}
	}
	return body, nil
}

// unwrapSigned turns a multipart/signed part (RFC 1847), PGP/MIME or S/MIME,
// into the part it signs, with the outer header's other fields kept. The
// signature can't survive the rewriting, and it names the owner: a PGP
// signature carries the key's ID, which a key server ties to the address,
// and an S/MIME one the certificate with the address in it. So the
// customer gets the reply unsigned. ok is false for anything else.
func unwrapSigned(h textproto.MIMEHeader, body []byte) (textproto.MIMEHeader, []byte, bool) {
	mt, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || mt != "multipart/signed" || params["boundary"] == "" {
		return h, body, false
	}
	p, err := multipart.NewReader(bytes.NewReader(body), params["boundary"]).NextRawPart()
	if err != nil {
		return h, body, false
	}
	raw, err := io.ReadAll(p)
	if err != nil {
		return h, body, false
	}
	out := make(textproto.MIMEHeader, len(h))
	for k, v := range h {
		if !strings.HasPrefix(strings.ToLower(k), "content-") {
			out[k] = v
		}
	}
	for k, v := range p.Header {
		if strings.HasPrefix(strings.ToLower(k), "content-") {
			out[k] = v
		}
	}
	if out.Get("Content-Type") == "" {
		out.Set("Content-Type", "text/plain; charset=us-ascii")
	}
	return out, raw, true
}

// keyOrSignature reports whether a part is an attached OpenPGP public key or
// a detached OpenPGP signature. Proton Mail's "Attach public key" adds the
// first, and both name the owner, so the part is left out of the reply.
func keyOrSignature(h textproto.MIMEHeader, body []byte) bool {
	mt, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	if mt == "application/pgp-keys" || mt == "application/pgp-signature" {
		return true
	}
	if _, k := kind(h); k == "other" {
		dec, ok := decode(h.Get("Content-Transfer-Encoding"), body)
		return ok && bytes.Contains(dec, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
	}
	return false
}

// stripClearsign turns an inline OpenPGP signed text (RFC 4880 section 7)
// back into the plain text: the armor header and Hash lines go, dash-escaped
// lines lose their "- ", and the signature block goes. ok is false when the
// text has no complete signed block.
func stripClearsign(text []byte) ([]byte, bool) {
	const begin, sigBegin, sigEnd = "-----BEGIN PGP SIGNED MESSAGE-----", "-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----"
	i := bytes.Index(text, []byte(begin))
	if i < 0 || (i > 0 && text[i-1] != '\n') {
		return text, false
	}
	j := bytes.Index(text[i:], []byte(sigBegin))
	if j < 0 {
		return text, false
	}
	j += i
	k := bytes.Index(text[j:], []byte(sigEnd))
	if k < 0 {
		return text, false
	}
	k += j + len(sigEnd)
	signed := text[i+len(begin) : j]
	// Armor headers (Hash: ...) end at the first empty line.
	if e := bytes.Index(signed, []byte("\n\n")); e >= 0 {
		signed = signed[e+2:]
	} else if e := bytes.Index(signed, []byte("\r\n\r\n")); e >= 0 {
		signed = signed[e+4:]
	}
	lines := bytes.SplitAfter(signed, []byte("\n"))
	var out bytes.Buffer
	out.Write(text[:i])
	for _, l := range lines {
		out.Write(bytes.TrimPrefix(l, []byte("- ")))
	}
	rest := text[k:]
	rest = bytes.TrimPrefix(bytes.TrimPrefix(rest, []byte("\r")), []byte("\n"))
	out.Write(rest)
	return out.Bytes(), true
}

// certLeak reports whether the signature part of a multipart/signed body is
// an S/MIME signature whose certificate names an owner address.
func (s *scrubber) certLeak(body []byte, boundary string) bool {
	r := multipart.NewReader(bytes.NewReader(body), boundary)
	// A signed body has two parts. Past MaxParts, flattenAll finds the body
	// unreadable and the reply is refused.
	for range MaxParts {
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
	return false
}

// leaf decodes a text part, replaces, and encodes it the same way again.
func (s *scrubber) leaf(params map[string]string, cte string, body []byte, isHTML bool) ([]byte, error) {
	dec, ok := decode(cte, body)
	if !ok {
		return nil, errUnreadable
	}
	// A charset nobody here can read could show the address in any bytes,
	// so such a part is refused rather than sent on unchecked.
	text, back, ok := toUTF8(params["charset"], dec)
	if !ok {
		return nil, errUnreadable
	}
	flowed := strings.EqualFold(params["format"], "flowed")
	delsp := strings.EqualFold(params["delsp"], "yes")
	text, unsigned := stripClearsign(text)
	if s.base64Leak(text) {
		return nil, encodedLeak{}
	}
	if !unsigned && !s.has(text) && !(flowed && (s.has(unflow(text, delsp)) || s.flowHas(text))) && !(isHTML && s.htmlLeak(text)) {
		return body, nil
	}
	out := text
	if isHTML {
		if out, ok = s.html(out); !ok {
			return nil, errUnreadable
		}
	} else if s.has(out) {
		out = s.text(out)
	}
	// format=flowed joins a line that ends in a space with the next one,
	// and with delsp=yes drops that space, so an address can be split
	// across two lines and only read whole once they are joined.
	if flowed {
		if un := unflow(out, delsp); s.has(un) {
			out = reflow(s.text(un), delsp)
		}
		// With delsp=no the space before a soft break stays in the joined
		// text, but a break inside an address still reads as one word in
		// many flowed readers, so the address is also read without it.
		out = s.flowPass(out, delsp)
	}
	// Whatever could not be replaced in a few rounds is not sent unchecked.
	if !isHTML && (s.foldHas(out) || flowed && s.flowHas(out)) {
		return nil, errUnreadable
	}
	return encode(cte, body, back(out)), nil
}

// decode undoes a Content-Transfer-Encoding. ok is false when the body is
// not valid in that encoding, or the encoding is not one mail uses.
func decode(cte string, body []byte) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "", "7bit", "8bit", "binary":
		return body, true
	case "base64":
		clean := string(stripSpace(body))
		if dec, err := base64.StdEncoding.DecodeString(clean); err == nil {
			return dec, true
		}
		// Some mail apps leave out the padding.
		dec, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "="))
		return dec, err == nil
	case "quoted-printable":
		dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		return dec, err == nil
	case "x-uuencode", "uuencode", "x-uue", "uue":
		return uudecode(body)
	}
	return nil, false
}

// encode applies a Content-Transfer-Encoding to b. orig is the body as it
// was, for the file name a uuencoded body carries.
func encode(cte string, orig, b []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return wrap76(base64.StdEncoding.EncodeToString(b))
	case "quoted-printable":
		var out bytes.Buffer
		w := quotedprintable.NewWriter(&out)
		_, _ = w.Write(b)
		_ = w.Close()
		return out.Bytes()
	case "x-uuencode", "uuencode", "x-uue", "uue":
		return uuencode(uuHead(orig), b)
	}
	return b
}

// boundaries finds the preamble before the first delimiter of a multipart
// body and the epilogue after its closing delimiter.
func boundaries(body []byte, boundary string) (pre, epi []byte) {
	delim := []byte("--" + boundary)
	switch i := bytes.Index(body, append([]byte("\n"), delim...)); {
	case bytes.HasPrefix(body, delim):
	case i >= 0:
		pre = body[:i]
	default:
		pre = body
	}
	if i := bytes.LastIndex(body, append(delim, '-', '-')); i >= 0 {
		epi = body[i+len(delim)+2:]
	}
	return pre, epi
}

func (s *scrubber) multipart(body []byte, boundary string, depth int) ([]byte, error) {
	r := multipart.NewReader(bytes.NewReader(body), boundary)
	type piece struct {
		h    textproto.MIMEHeader
		body []byte
	}
	var parts []piece
	// Mail apps don't show the preamble or the epilogue, but a reader that
	// opens the raw mail sees them. One that names the owner is dropped.
	pre, epi := boundaries(body, boundary)
	changed := s.has(pre) || s.has(epi)
	if changed {
		s.found = true
	}
	for {
		p, err := r.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errUnreadable
		}
		if s.parts++; s.parts > MaxParts {
			return nil, errTooManyParts
		}
		raw, err := io.ReadAll(p)
		if err != nil {
			return nil, errUnreadable
		}
		h := p.Header
		if uh, ub, ok := unwrapSigned(h, raw); ok {
			h, raw, changed = uh, ub, true
		}
		if keyOrSignature(h, raw) {
			changed = true
			continue
		}
		out, err := s.part(h, raw, depth+1)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(out, raw) {
			changed = true
		}
		if hh := s.header(h); !equalHeader(hh, h) {
			// A file name can name the owner too, for example
			// "owner@mail.example.vcf".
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

// header rewrites private addresses in a part's own header values, and the
// owner's name in its file name.
func (s *scrubber) header(h textproto.MIMEHeader) textproto.MIMEHeader {
	out := make(textproto.MIMEHeader, len(h))
	for k, vs := range h {
		for _, v := range vs {
			switch {
			case k == "Content-Type" || k == "Content-Disposition":
				v = s.mediaHeader(v)
			case s.has([]byte(v)):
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

// dropHeaders are lines of an attached message's header that name the
// owner's computer and network rather than the mailbox.
var dropHeaders = map[string]bool{"received": true, "x-originating-ip": true}

func (s *scrubber) embedded(body []byte, depth int) ([]byte, error) {
	m, err := Parse(body)
	if err != nil {
		return nil, errUnreadable
	}
	end, sep := headerEnd(body)
	head := s.embeddedHeader(body[:end+sep])
	inner, err := s.part(m.Header, m.Body, depth+1)
	if err != nil {
		return nil, err
	}
	return append(append([]byte{}, head...), inner...), nil
}

// embeddedHeader rewrites an attached message's header line by line. Names
// and addresses in RFC 2047 encoded words are read decoded, and Received and
// X-Originating-IP lines are dropped. When nothing matches, the header comes
// back unchanged.
func (s *scrubber) embeddedHeader(head []byte) []byte {
	var out bytes.Buffer
	changed := false
	for _, line := range bytes.SplitAfter(unfoldHeader(head), []byte("\n")) {
		body := bytes.TrimRight(line, "\r\n")
		end := line[len(body):]
		name, _, ok := bytes.Cut(body, []byte(":"))
		if ok && dropHeaders[strings.ToLower(strings.TrimSpace(string(name)))] {
			changed = true
			continue
		}
		if dec := []byte(decodeWords(string(body))); s.has(dec) {
			body = []byte(encodeWords(string(s.text(dec))))
			changed = true
		}
		out.Write(body)
		out.Write(end)
	}
	if !changed {
		return head
	}
	return out.Bytes()
}

// flatten is every part of a body, decoded and unfolded, joined for
// searching. It reads attachments of every type, because a signed part
// cannot be changed and so must not carry a leak anywhere.
func flatten(h textproto.MIMEHeader, body []byte, depth int) []byte {
	out, _ := flattenAll(h, body, depth)
	return out
}

// flattenAll is flatten that also reports whether every part could be read.
// More than MaxParts parts count as unreadable.
func flattenAll(h textproto.MIMEHeader, body []byte, depth int) ([]byte, bool) {
	n := 0
	return flattenParts(h, body, depth, &n)
}

func flattenParts(h textproto.MIMEHeader, body []byte, depth int, parts *int) ([]byte, bool) {
	if depth > maxDepth {
		return body, false
	}
	params, k := kind(h)
	ok := true
	dec, decOK := decode(h.Get("Content-Transfer-Encoding"), body)
	if !decOK {
		dec, ok = body, false
	}
	if text, _, csOK := toUTF8(params["charset"], dec); csOK {
		dec = text
	} else if k == "text" {
		ok = false
	}
	var out bytes.Buffer
	if depth > 0 {
		// A part's own header can carry a file name. At depth 0 h is the
		// whole reply's header, which names the owner as sender by design.
		for _, vs := range h {
			for _, v := range vs {
				out.WriteString(decodeWords(v) + "\n")
				if _, p, err := mime.ParseMediaType(ext2231(v)); err == nil {
					out.WriteString(decodeWords(p["name"]) + " " + decodeWords(p["filename"]) + "\n")
				}
			}
		}
	}
	switch {
	case (k == "multipart" || k == "signed" || k == "pgp-signed") && params["boundary"] != "":
		r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			p, err := r.NextRawPart()
			if err != nil {
				if err != io.EOF {
					out.Write(unfold(dec))
					ok = false
				}
				break
			}
			if *parts++; *parts > MaxParts {
				ok = false
				break
			}
			raw, err := io.ReadAll(p)
			if err != nil {
				ok = false
			}
			sub, subOK := flattenParts(p.Header, raw, depth+1, parts)
			out.Write(sub)
			ok = ok && subOK
		}
	case k == "certificate":
		// Checked on its own by certLeak, so the error can say what to do.
	case k == "message":
		if m, err := Parse(dec); err == nil {
			end, sep := headerEnd(dec)
			out.WriteString(decodeWords(string(unfoldHeader(dec[:end+sep]))))
			sub, subOK := flattenParts(m.Header, m.Body, depth+1, parts)
			out.Write(sub)
			ok = ok && subOK
		} else {
			out.Write(dec)
		}
	default:
		out.Write(unfold(dec))
		if mt, _, _ := mime.ParseMediaType(ext2231(h.Get("Content-Type"))); k == "text" && isHTML(mt, partName(h, params)) {
			// Read as a mail app shows the HTML, see htmlView.
			for _, o := range htmlModes {
				out.WriteString("\n")
				out.Write(buildHTMLView(dec, o).text)
			}
		}
		if strings.EqualFold(params["format"], "flowed") {
			out.WriteString("\n")
			out.Write(unflow(dec, strings.EqualFold(params["delsp"], "yes")))
			out.WriteString("\n")
			fv, _ := flowView(dec)
			out.Write(fv)
		}
	}
	out.WriteString("\n")
	return out.Bytes(), ok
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

// utf16Text keeps the ASCII letters of little- or big-endian UTF-16 text, so
// an address stored that way can be matched. Other bytes become spaces.
func utf16Text(b []byte) []byte {
	out := make([]byte, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		lo, hi := b[i], b[i+1]
		switch {
		case hi == 0 && lo >= 0x20 && lo < 0x7f:
			out = append(out, lo)
		case lo == 0 && hi >= 0x20 && hi < 0x7f:
			out = append(out, hi)
		default:
			out = append(out, ' ')
		}
	}
	return out
}

// partName is the file name of a part: Content-Disposition's filename, or
// else Content-Type's name, decoded from RFC 2047 and RFC 2231.
func partName(h textproto.MIMEHeader, ctParams map[string]string) string {
	name := decodeWords(ctParams["name"])
	if _, dp, err := mime.ParseMediaType(ext2231(h.Get("Content-Disposition"))); err == nil && dp["filename"] != "" {
		name = decodeWords(dp["filename"])
	}
	return name
}
