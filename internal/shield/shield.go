// Package shield rebuilds a mail from its harmless parts only.
//
// It does not look for known attacks. Every text, page and file is taken
// apart by a memory-safe parser and written again from an allow list, so a
// payload nobody has seen before is left behind with everything else that is
// not on the list. This is content disarm and reconstruction. What cannot be
// rebuilt is passed on with a label or, when it can run code by itself, taken
// out. The caller keeps the original, so nothing is ever lost.
package shield

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
)

// Limits for one mail. A part over them is taken out with a note, and the
// rest of the mail goes on. Only a mail whose structure can't be read at all
// makes Clean return an error. The box that runs Clean sets its time limit.
const (
	maxDepth = 8        // nested multiparts, attached mails and archives
	maxParts = 400      // parts in one mail, archive members included
	maxText  = 4 << 20  // one text or HTML part
	maxTotal = 64 << 20 // bytes unpacked from one mail
)

// ErrUnreadable means the mail's structure could not be read, so it could
// not be rebuilt either.
var ErrUnreadable = errors.New("the structure of the mail could not be read")

// Options choose what is kept.
type Options struct {
	// KeepRemoteImages leaves pictures that load from the internet. Tiny and
	// hidden ones, which only track the reader, are removed either way.
	KeepRemoteImages bool
	// Room says there is a scan room. Documents that can't be rebuilt here
	// are then taken out and listed in Report.Room.
	Room bool
	// Banner is a note written above the text of the mail.
	Banner string
	// Start, when set, turns the mail links in the mail into the start
	// address of the address they write to, so an answer leaves from the
	// support address and never from the owner's own.
	Start *Start
}

// Start says how to write a start address: Prefix, "new.", the local part,
// "=", the domain, "=" and As when it is set, "@" and Domain (AGENTS.md,
// "Build a start address"). A mail link to one of the Ours domains stays.
type Start struct {
	Prefix, Domain, As string
	Ours               []string
	// Reply is the conversation's reply address. An invitation's answer
	// goes there, so it comes back through the relay as the owner's reply.
	Reply string
}

// What happened to a part.
const (
	Cleaned   = "cleaned"   // something harmful or hidden was left out
	Withheld  = "withheld"  // the file was taken out
	Unchecked = "unchecked" // passed on, but nobody could look inside
)

// Note is one thing the reader should know.
type Note struct {
	Action string // Cleaned, Withheld or Unchecked
	Name   string // the file name, or "message" for the text of the mail
	Why    string
}

// Report says what Clean did. Counts are used by the novelty check.
type Report struct {
	Notes     []Note
	Hidden    int  // pieces of text the reader could not have seen
	Invisible int  // invisible characters taken out
	Remote    int  // remote pictures taken out
	Active    int  // scripts, forms, macros and automatic actions left out
	Sheets    int  // styles that load, move or read something
	Mislinked int  // links whose text names another site
	AIOrders  bool // hidden text was written as an order to an AI assistant
	Links     []string
	Files     int
	Rebuilt   int   // files whose bytes changed when they were written again
	Changed   int   // mail links sent to the start address and styles left out of a page
	Room      []Doc // documents for the scan room
}

// Doc is a document whose pages the scan room can turn into pictures.
type Doc struct {
	Name, Kind string
	Data       []byte
}

func (r *Report) note(action, name, why string) {
	for _, n := range r.Notes {
		if n == (Note{action, name, why}) {
			return
		}
	}
	if len(r.Notes) < 60 {
		r.Notes = append(r.Notes, Note{action, name, why})
	}
}

// Lossy reports whether something was left out that the reader may want back.
// Invisible characters and trackers do not count.
func (r *Report) Lossy() bool {
	for _, n := range r.Notes {
		if n.Action != Unchecked {
			return true
		}
	}
	return false
}

// Withheld lists the names of the files that were taken out.
func (r *Report) Withheld() []string {
	var out []string
	for _, n := range r.Notes {
		if n.Action == Withheld {
			out = append(out, n.Name)
		}
	}
	return out
}

type cleaner struct {
	opt   Options
	rep   *Report
	said  map[string]bool // where the banner was written: text and HTML
	parts int
	total int
	// attached counts the attached mails around the current part, and sealed
	// says a signed or encrypted part went through untouched.
	attached int
	sealed   bool
	// checking counts the signed parts around the current part. Inside one,
	// every part that would come out of the cleaner different from how it
	// came counts as Changed, so the signed original passes only when the
	// clean copy would show the reader the same thing.
	checking int
	// onlyAddresses has calAddresses change addresses and leave the rest of
	// a line as it came, see Addresses.
	onlyAddresses bool
	// alts are the multipart/alternative parts around the current part, the
	// innermost last, with the words of their plain text and HTML parts.
	alts []*alt
}

type alt struct{ plain, page strings.Builder }

func (c *cleaner) grow(n int) error {
	c.total += n
	if c.total > maxTotal {
		return fmt.Errorf("%w: it unpacks to more than %d MB", ErrUnreadable, maxTotal>>20)
	}
	return nil
}

// skip takes one part out with a note, so the rest of the mail goes on.
func (c *cleaner) skip(name, why string) (*out, error) {
	c.rep.note(Withheld, or(name, "part of the mail"), why)
	return nil, nil
}

// Clean rebuilds the content described by h and body. The returned header
// holds only the content fields. An encrypted mail comes back unchanged.
func Clean(h textproto.MIMEHeader, body []byte, opt Options) (textproto.MIMEHeader, []byte, *Report, error) {
	c := &cleaner{opt: opt, rep: &Report{}, said: map[string]bool{}}
	p, err := c.part(h, body, 0)
	if err != nil {
		return nil, nil, c.rep, err
	}
	if p == nil {
		p = textPart(opt.Banner)
	} else if opt.Banner != "" && len(c.said) == 0 && !c.sealed {
		p = join("multipart/mixed", []*out{textPart(opt.Banner), p}, "") // a mail that is only a file
	}
	return p.head, p.body, c.rep, nil
}

// Text is a mail with nothing but s in it.
func Text(s string) (textproto.MIMEHeader, []byte) {
	p := textPart(s)
	return p.head, p.body
}

// Above puts s as a text part of its own above content that is clean already.
func Above(s string, h textproto.MIMEHeader, body []byte) (textproto.MIMEHeader, []byte) {
	p := join("multipart/mixed", []*out{textPart(s), {h, body}}, "")
	return p.head, p.body
}

// WithBanner writes s above the text of a mail that Clean already rebuilt,
// without cleaning it again: into its first plain text and first HTML part,
// or as a part of its own above a mail that has neither. A sealed mail,
// signed or encrypted as a whole, is left as it is. link, when set, is an
// address in s that opens a new mail to it.
func WithBanner(s, link string, h textproto.MIMEHeader, body []byte) (textproto.MIMEHeader, []byte) {
	if s == "" {
		return h, body
	}
	mt, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	switch mt {
	case "multipart/encrypted", "multipart/signed", "application/pkcs7-mime", "application/x-pkcs7-mime":
		return h, body
	}
	said := map[string]bool{}
	p, ok := banner(s, link, &out{h, body}, said, 0)
	if !ok || len(said) == 0 {
		return Above(s, h, body)
	}
	return p.head, p.body
}

// banner finds the text parts of a rebuilt mail. Every part was written by
// this package, so its structure is known to be plain.
func banner(s, link string, p *out, said map[string]bool, depth int) (*out, bool) {
	mt, params, err := mime.ParseMediaType(p.head.Get("Content-Type"))
	if err != nil || depth > maxDepth {
		return p, false
	}
	if disp, _, _ := mime.ParseMediaType(p.head.Get("Content-Disposition")); disp == "attachment" || params["name"] != "" {
		return p, true // a file, not the text of the mail
	}
	switch {
	case (mt == "text/plain" || mt == "text/html") && !said[mt]:
		raw, err := decode(p.head.Get("Content-Transfer-Encoding"), p.body)
		if err != nil {
			return p, false
		}
		said[mt] = true
		t := string(raw)
		if mt == "text/html" {
			if !strings.Contains(t, "<body>") {
				return p, false
			}
			return htmlPart(strings.Replace(t, "<body>", "<body>"+bannerHTML(s, link), 1)), true
		}
		return textPart(s + "\n" + t), true
	case mt == "multipart/mixed" || mt == "multipart/alternative" || mt == "multipart/related" || mt == "multipart/report":
		mr := multipart.NewReader(bytes.NewReader(p.body), params["boundary"])
		var kids []*out
		for {
			k, err := mr.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return p, false
			}
			data, err := io.ReadAll(k)
			if err != nil {
				return p, false
			}
			head := textproto.MIMEHeader{}
			for _, f := range contentFields {
				if v := k.Header.Get(f); v != "" {
					head.Set(f, v)
				}
			}
			n, ok := banner(s, link, &out{head, data}, said, depth+1)
			if !ok {
				return p, false
			}
			kids = append(kids, n)
		}
		if mt == "multipart/mixed" && depth == 0 && len(said) == 0 {
			return p, true
		}
		return join(mt, kids, params["report-type"]), true
	}
	return p, true
}

// banner gives the note for the first text or HTML part of the mail itself.
func (c *cleaner) banner(kind string) string {
	if c.opt.Banner == "" || c.said[kind] || c.attached > 0 {
		return ""
	}
	c.said[kind] = true
	return c.opt.Banner
}

// out is one finished part.
type out struct {
	head textproto.MIMEHeader
	body []byte // already transfer encoded
}

// part rebuilds one part. Inside a signed part it also compares what it
// wrote with what came, see differs.
func (c *cleaner) part(h textproto.MIMEHeader, body []byte, depth int) (*out, error) {
	if c.checking == 0 {
		return c.rebuildPart(h, body, depth)
	}
	before := c.rep.Changed
	// A field that a part has twice, such as two Content-Type fields, is
	// read one way here and may be read the other way by a mail app (RFC
	// 2045 allows each once). The copy has each once, so it differs.
	for k, v := range h {
		if len(v) > 1 && strings.HasPrefix(strings.ToLower(k), "content-") || len(v) > 1 && strings.EqualFold(k, "MIME-Version") {
			c.rep.Changed++
			break
		}
	}
	p, err := c.rebuildPart(h, body, depth)
	if err == nil && c.rep.Changed == before && differs(h, body, p) {
		c.rep.Changed++
	}
	return p, err
}

func (c *cleaner) rebuildPart(h textproto.MIMEHeader, body []byte, depth int) (*out, error) {
	c.parts++
	if depth > maxDepth || c.parts > maxParts {
		return c.skip(partName(h, nil), "the mail holds too many parts, or parts inside each other too deep, to check them all")
	}
	ct := h.Get("Content-Type")
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil && ct != "" {
		// A mail app may still make something of a type Go refuses, so the
		// part is judged by its content alone.
		mt, params = "application/octet-stream", map[string]string{}
	}
	if ct == "" {
		mt = "text/plain" // RFC 2045 section 5.2
	}
	switch {
	case mt == "multipart/encrypted":
		if encrypted(params, body) {
			c.sealed = true // no note: the owner reads it as always
			return same(h, body), nil
		}
		return c.multipart("multipart/mixed", params, body, depth)
	case mt == "multipart/signed":
		return c.signed(h, params, body, depth)
	case strings.HasPrefix(mt, "multipart/"):
		return c.multipart(mt, params, body, depth)
	case mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime" || smimeEnding[ending(partName(h, params))]:
		// Mail apps open a part as S/MIME by its type or by a .p7m name.
		if p, ok, err := c.smime(h, mt, body, depth); ok || err != nil {
			return p, err
		}
		// Not CMS, so not encrypted mail: a file like any other, never under
		// a type or a name that a mail app would open as S/MIME.
		name := partName(h, params)
		if smimeEnding[ending(name)] {
			name = safeName(name, "smime", ".bin")
		}
		mt, params = "application/octet-stream", map[string]string{"name": name}
		h = textproto.MIMEHeader{"Content-Transfer-Encoding": h.Values("Content-Transfer-Encoding"), "Content-Id": h.Values("Content-Id"),
			"Content-Disposition": {mime.FormatMediaType("attachment", map[string]string{"filename": name})}}
	}

	name := partName(h, params)
	raw, err := decode(h.Get("Content-Transfer-Encoding"), body)
	if err != nil {
		return c.skip(name, "it is written in a way mail apps don't agree on, so it can't be checked")
	}
	if err := c.grow(len(raw)); err != nil {
		return c.skip(name, "the mail unpacks to far more than its size, which can jam a computer")
	}
	disp, _, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	attached := disp == "attachment" || name != ""

	switch {
	case mt == "message/rfc822" || mt == "message/global":
		return c.mail(raw, name, depth)
	case mt == "message/delivery-status" || mt == "message/disposition-notification" || mt == "text/rfc822-headers":
		return c.report(mt, raw), nil
	case strings.HasPrefix(mt, "message/"):
		// message/external-body makes the mail app fetch a file, and
		// message/partial hides a mail in pieces (RFC 2046 section 5.2).
		c.rep.Active++
		c.rep.note(Withheld, or(name, mt), "this kind of part loads its content from somewhere else")
		return nil, nil
	case !attached && (mt == "text/plain" || mt == "text/html" || mt == "text/enriched"):
		if len(raw) > maxText {
			// Too long to rebuild, so it comes whole as a plain text file.
			c.rep.note(Unchecked, "message.txt", "the text is too long to check, so it comes as a plain text file")
			head := textproto.MIMEHeader{}
			cp := map[string]string{"name": "message.txt"}
			if cs := params["charset"]; token(cs) {
				cp["charset"] = cs
			}
			head.Set("Content-Type", mime.FormatMediaType("text/plain", cp))
			head.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "message.txt"}))
			head.Set("Content-Transfer-Encoding", "base64")
			return &out{head, encode64(raw)}, nil
		}
		s := toUTF8(raw, params["charset"], mt == "text/html")
		if mt == "text/html" {
			p := c.html(s, "message")
			if c.checking > 0 && !samePage(s, p) {
				c.rep.Changed++ // something on the page was left out or written another way
			}
			if a := c.alt(); a != nil {
				a.page.WriteString(strip(p) + "\n")
			}
			if b := c.banner("html"); b != "" {
				p = strings.Replace(p, "<body>", "<body>"+bannerHTML(b, ""), 1)
			}
			return htmlPart(p), nil
		}
		s = c.text(s)
		c.sites(s)
		if a := c.alt(); a != nil && mt == "text/plain" {
			a.plain.WriteString(s + "\n")
		}
		if b := c.banner("text"); b != "" {
			s = b + "\n" + s
		}
		return textPart(s), nil
	}
	return c.file(h, mt, params, name, disp, raw, depth)
}

// file rebuilds an attachment and writes it under a name that fits what it
// really is.
func (c *cleaner) file(h textproto.MIMEHeader, mt string, params map[string]string, name, disp string, raw []byte, depth int) (*out, error) {
	c.rep.Files++
	f, err := c.rebuild(name, mt, params["charset"], raw, depth)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, nil
	}
	if !bytes.Equal(f.data, raw) {
		c.rep.Rebuilt++
	}
	// An invitation that came unnamed is a view of the mail, next to its text
	// (RFC 6047 section 2.4). With a file name Outlook shows it as an
	// attachment without Accept and Decline.
	if name == "" && disp != "attachment" && mt == "text/calendar" && f.mime == "text/calendar" {
		f.name = ""
	}
	head := textproto.MIMEHeader{}
	cp := map[string]string{}
	if f.name != "" {
		cp["name"] = f.name
	}
	if f.charset != "" {
		cp["charset"] = f.charset
	}
	if m := params["method"]; f.mime == "text/calendar" && token(m) {
		cp["method"] = m
	}
	head.Set("Content-Type", mime.FormatMediaType(f.mime, cp))
	if disp != "inline" && (disp != "" || f.name != "") {
		disp = "attachment"
	}
	if disp != "" {
		dp := map[string]string{}
		if f.name != "" {
			dp["filename"] = f.name
		}
		head.Set("Content-Disposition", mime.FormatMediaType(disp, dp))
	}
	if id := contentID(h.Get("Content-Id")); id != "" {
		head.Set("Content-Id", id)
	}
	head.Set("Content-Transfer-Encoding", "base64")
	return &out{head, encode64(f.data)}, nil
}

// multipart rebuilds every part under a boundary of our own. The mail app
// then reads the same parts this package read, however it treats a broken
// boundary.
func (c *cleaner) multipart(mt string, params map[string]string, body []byte, depth int) (*out, error) {
	b := params["boundary"]
	if b == "" {
		return c.skip("", "a part of the mail is broken, so it can't be checked")
	}
	mr := multipart.NewReader(bytes.NewReader(body), b)
	var kids []*out
	if mt == "multipart/alternative" {
		a := &alt{}
		c.alts = append(c.alts, a)
		defer func() {
			c.alts = c.alts[:len(c.alts)-1]
			c.unseen(a)
		}()
	}
	for {
		p, err := mr.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			// The end marker is missing in some real mail. What was read
			// until here is kept.
			if len(kids) > 0 && errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			if depth == 0 && len(kids) == 0 {
				return nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
			}
			c.skip("", "the rest of the mail is broken, so it can't be checked")
			break
		}
		data, err := io.ReadAll(p)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			c.skip(partName(p.Header, nil), "this part is broken, so it can't be checked")
			continue
		}
		k, err := c.part(p.Header, data, depth+1)
		if err != nil {
			return nil, err
		}
		if k != nil {
			kids = append(kids, k)
		}
	}
	if len(kids) == 0 {
		return textPart(""), nil
	}
	switch mt {
	case "multipart/mixed", "multipart/alternative", "multipart/related", "multipart/report":
	default:
		mt = "multipart/mixed"
	}
	return join(mt, kids, params["report-type"]), nil
}

// alt is the innermost multipart/alternative part around the current part,
// or nil. An attached mail has alternatives of its own.
func (c *cleaner) alt() *alt {
	if len(c.alts) == 0 {
		return nil
	}
	return c.alts[len(c.alts)-1]
}

// unseen judges the lines of a plain text alternative that say what its
// HTML part does not. A reader of the page never sees them, and an AI that
// reads the mail may read only the plain part, so they get the check hidden
// text gets. A line counts when three words in a row in it are not in the
// page. Lines the page also has were in plain sight.
func (c *cleaner) unseen(a *alt) {
	if a.plain.Len() == 0 || a.page.Len() == 0 {
		return
	}
	seen := map[[3]string]bool{}
	w := words(a.page.String())
	for i := 0; i+3 <= len(w) && len(seen) < 1<<18; i++ {
		seen[[3]string{w[i], w[i+1], w[i+2]}] = true
	}
	var out strings.Builder
	for _, line := range strings.Split(a.plain.String(), "\n") {
		lw := words(line)
		for i := 0; i+3 <= len(lw); i++ {
			if !seen[[3]string{lw[i], lw[i+1], lw[i+2]}] {
				out.WriteString(line + "\n")
				break
			}
		}
	}
	if s := out.String(); orderRe.MatchString(strings.Join(strings.Fields(s), " ")) {
		c.rep.Hidden++
		c.orders(s)
	}
}

// words are the lower-case words of s, without punctuation.
func words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

func join(mt string, kids []*out, reportType string) *out {
	b := boundary()
	var buf bytes.Buffer
	for _, k := range kids {
		buf.WriteString("--" + b + "\r\n")
		for _, f := range contentFields {
			if v := k.head.Get(f); v != "" {
				buf.WriteString(f + ": " + v + "\r\n")
			}
		}
		buf.WriteString("\r\n")
		buf.Write(k.body)
		buf.WriteString("\r\n")
	}
	buf.WriteString("--" + b + "--\r\n")
	p := map[string]string{"boundary": b}
	if mt == "multipart/report" && token(reportType) {
		p["report-type"] = reportType
	}
	head := textproto.MIMEHeader{}
	head.Set("Content-Type", mime.FormatMediaType(mt, p))
	return &out{head, buf.Bytes()}
}

var contentFields = []string{"Content-Type", "Content-Transfer-Encoding", "Content-Disposition", "Content-Id"}

// signed passes a signed mail on untouched when there was nothing to clean,
// so its signature still checks out. Otherwise the clean copy goes out
// without the signature: a signature proves who wrote the mail, not that it
// is safe, and anyone can write "multipart/signed" on an attack. A clean
// copy can't keep the signature, since it no longer matches the bytes signed.
func (c *cleaner) signed(h textproto.MIMEHeader, params map[string]string, body []byte, depth int) (*out, error) {
	p, err := c.sealedPart(func() (*out, error) { return c.multipart("multipart/mixed", params, body, depth) })
	if err != nil || p != nil {
		return p, err
	}
	c.sealed = true
	return same(h, body), nil
}

// sealedPart cleans the content of a signed part with run. It returns nil
// when nothing in it needed a change, so the signed original can pass, and
// otherwise the clean copy with a note that the signature was left out.
func (c *cleaner) sealedPart(run func() (*out, error)) (*out, error) {
	outer := c.rep
	c.rep = &Report{}
	c.checking++
	p, err := run()
	c.checking--
	inner := c.rep
	c.rep = outer
	if err != nil {
		return nil, err
	}
	// Anything rebuilt counts: pictures drawn again, loads taken out, links
	// marked or sent to the start address, styles left out. The original
	// bytes would bring all of it back.
	dirty := inner.Active+inner.Sheets+inner.Hidden+inner.Invisible+inner.Remote+inner.Rebuilt+inner.Mislinked+inner.Changed > 0 || inner.Lossy()
	c.rep.merge(inner)
	if !dirty {
		return nil, nil
	}
	c.rep.note(Cleaned, "message", "its digital signature no longer fits the cleaned copy, so the signature was left out")
	if p == nil {
		p = textPart("")
	}
	return p, nil
}

func (r *Report) merge(o *Report) {
	for _, n := range o.Notes {
		r.note(n.Action, n.Name, n.Why)
	}
	r.Hidden += o.Hidden
	r.Invisible += o.Invisible
	r.Remote += o.Remote
	r.Active += o.Active
	r.Sheets += o.Sheets
	r.Mislinked += o.Mislinked
	r.AIOrders = r.AIOrders || o.AIOrders
	r.Links = append(r.Links, o.Links...)
	r.Files += o.Files
	r.Rebuilt += o.Rebuilt
	r.Changed += o.Changed
	r.Room = append(r.Room, o.Room...)
}

// encrypted reports whether a multipart/encrypted part is what RFC 1847 and
// RFC 3156 section 4 describe: a control part that says "Version: 1", and a
// part that holds nothing but one ASCII armoured message (RFC 4880 section
// 6.2). Anything else only borrows the name, and is cleaned like any mail.
func encrypted(params map[string]string, body []byte) bool {
	if !strings.EqualFold(params["protocol"], "application/pgp-encrypted") || params["boundary"] == "" {
		return false
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	want := []string{"application/pgp-encrypted", "application/octet-stream"}
	for i := 0; ; i++ {
		p, err := mr.NextRawPart()
		if err == io.EOF {
			return i == len(want)
		}
		if err != nil || i >= len(want) {
			return false
		}
		mt, _, err := mime.ParseMediaType(p.Header.Get("Content-Type"))
		if err != nil || mt != want[i] {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(p, maxTotal+1))
		if err != nil || len(data) > maxTotal {
			return false
		}
		if data, err = decode(p.Header.Get("Content-Transfer-Encoding"), data); err != nil {
			return false
		}
		if i == 0 && strings.TrimSpace(strings.ReplaceAll(string(data), "\r", "")) != "Version: 1" {
			return false
		}
		if i == 1 && !armoured(data) {
			return false
		}
	}
}

// armoured reports whether b is one ASCII armoured OpenPGP message and
// nothing else (RFC 4880 section 6.2): the header line, armour headers,
// Radix-64 lines with their checksum, and the tail line, with only blank
// lines around them. Nothing in it can be shown as a page or a file.
func armoured(b []byte) bool {
	lines := strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	if len(lines) == 0 || strings.TrimRight(lines[0], " \t") != "-----BEGIN PGP MESSAGE-----" {
		return false
	}
	data, end := false, false
	for _, l := range lines[1:] {
		l = strings.TrimRight(l, " \t")
		switch {
		case l == "":
		case end:
			return false // something after the tail line
		case l == "-----END PGP MESSAGE-----":
			end = true
		case radix64(l):
			data = true
		case !data && strings.Contains(l, ": ") && ascii([]byte(l)) && !strings.ContainsAny(l, "<>&"):
			// an armour header such as "Version: ..." or "Comment: ..."
		default:
			return false
		}
	}
	return data
}

func radix64(l string) bool {
	for _, c := range l {
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

// mail rebuilds an attached mail: the fields a reader needs, and its content
// through the same cleaner.
func (c *cleaner) mail(raw []byte, name string, depth int) (*out, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		c.rep.note(Withheld, or(name, "attached mail"), "the attached mail is broken and could not be read")
		return nil, nil
	}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
	}
	c.attached++
	p, err := c.part(textproto.MIMEHeader(m.Header), body, depth+1)
	c.attached--
	if err != nil {
		return nil, err
	}
	if p == nil {
		p = textPart("")
	}
	var b bytes.Buffer
	for _, f := range []string{"From", "To", "Cc", "Date", "Subject", "Message-Id"} {
		v := m.Header.Get(f)
		if v == "" || len(v) >= 2000 {
			continue
		}
		switch f {
		case "Subject":
			v, _ = Header(v, c.rep)
		case "From", "To", "Cc":
			v = c.addresses(v)
		}
		b.WriteString(f + ": " + strings.Map(noBreaks, v) + "\r\n")
	}
	b.WriteString("Mime-Version: 1.0\r\n")
	for _, f := range contentFields {
		if v := p.head.Get(f); v != "" {
			b.WriteString(f + ": " + v + "\r\n")
		}
	}
	b.WriteString("\r\n")
	b.Write(p.body)
	head := textproto.MIMEHeader{}
	head.Set("Content-Type", "message/rfc822")
	// RFC 2046 section 5.2.1 allows only 7bit, 8bit and binary here. Every
	// line written above is ASCII.
	head.Set("Content-Transfer-Encoding", "7bit")
	if !ascii(b.Bytes()) {
		head.Set("Content-Transfer-Encoding", "8bit")
	}
	head.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": safeName(name, "mail", ".eml")}))
	return &out{head, b.Bytes()}, nil
}

var words2047 = &mime.WordDecoder{CharsetReader: charset.NewReaderLabel}

// Header returns an unstructured header field, such as Subject, without
// the invisible characters text loses (see visible), written again as an
// RFC 2047 encoded word when anything was taken out. Otherwise it is
// returned byte for byte. rep counts what was taken out, and tag
// characters that spell orders to an AI count as hidden orders.
func Header(v string, rep *Report) (string, bool) {
	d, err := words2047.DecodeHeader(v)
	if err != nil {
		d = v
	}
	t, n, tags := visible(d)
	if n == 0 {
		return v, false
	}
	c := &cleaner{rep: rep}
	c.rep.Invisible += n
	if tags != "" {
		c.rep.Hidden++
		c.orders(tags)
	}
	t = strings.Map(noBreaks, t)
	e := mime.QEncoding.Encode("utf-8", t)
	for rs := []rune(t); len(e) > 900 && len(rs) > 0; e = mime.QEncoding.Encode("utf-8", string(rs)) {
		rs = rs[:len(rs)*3/4] // a header line may not pass 998 (RFC 5322 2.1.1)
	}
	return e, true
}

// addresses cleans the names and addresses of an address field the way
// Header cleans a Subject. A field that can't be parsed is cleaned as text.
func (c *cleaner) addresses(v string) string {
	list, err := (&mail.AddressParser{WordDecoder: words2047}).ParseList(v)
	if err != nil {
		v, _ = Header(v, c.rep)
		return v
	}
	n := 0
	out := make([]string, len(list))
	for i, a := range list {
		name, k, tags := visible(a.Name)
		addr, j, _ := visible(a.Address)
		n += k + j
		if tags != "" {
			c.rep.Hidden++
			c.orders(tags)
		}
		out[i] = (&mail.Address{Name: name, Address: addr}).String()
	}
	if n == 0 {
		return v
	}
	c.rep.Invisible += n
	return strings.Join(out, ", ")
}

func (c *cleaner) report(mt string, raw []byte) *out {
	head := textproto.MIMEHeader{}
	head.Set("Content-Type", mt)
	s := c.text(strings.ToValidUTF8(string(raw), "?"))
	if ascii([]byte(s)) {
		head.Set("Content-Transfer-Encoding", "7bit")
	} else {
		head.Set("Content-Transfer-Encoding", "8bit")
	}
	return &out{head, []byte(crlf(s))}
}

func same(h textproto.MIMEHeader, body []byte) *out {
	head := textproto.MIMEHeader{}
	for _, f := range contentFields {
		if v := h.Get(f); v != "" {
			head.Set(f, v)
		}
	}
	return &out{head, body}
}

func textPart(s string) *out { return written("text/plain", s) }
func htmlPart(s string) *out { return written("text/html", s) }

func written(mt, s string) *out {
	head := textproto.MIMEHeader{}
	head.Set("Content-Type", mt+"; charset=utf-8")
	head.Set("Content-Transfer-Encoding", "quoted-printable")
	var b bytes.Buffer
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(crlf(s)))
	_ = w.Close()
	return &out{head, b.Bytes()}
}

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

func decode(cte string, body []byte) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return decode64(body), nil
	case "quoted-printable":
		b, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		if err != nil {
			// Broken escapes are common in real mail. Go returns what came
			// before the first one, so they are read the lenient way.
			return looseQP(body), nil
		}
		return b, nil
	case "", "7bit", "8bit", "binary":
		return body, nil
	}
	return nil, errors.New("unknown transfer encoding")
}

// decode64 ignores everything outside the alphabet, as RFC 2045 section 6.8
// asks. Padding ends a piece, and a body written in several padded pieces is
// read piece by piece, as mail apps do.
func decode64(b []byte) []byte {
	var out []byte
	piece := make([]byte, 0, len(b))
	flush := func() {
		if len(piece)%4 == 1 {
			piece = piece[:len(piece)-1]
		}
		dst := make([]byte, base64.RawStdEncoding.DecodedLen(len(piece)))
		n, _ := base64.RawStdEncoding.Decode(dst, piece)
		out = append(out, dst[:n]...)
		piece = piece[:0]
	}
	for _, c := range b {
		switch {
		case c == '=':
			if len(piece) > 0 {
				flush()
			}
		case 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/':
			piece = append(piece, c)
		}
	}
	flush()
	return out
}

func looseQP(b []byte) []byte {
	var o bytes.Buffer
	for i := 0; i < len(b); i++ {
		if b[i] != '=' {
			o.WriteByte(b[i])
			continue
		}
		if i+2 < len(b) {
			if v, err := hex.DecodeString(string(b[i+1 : i+3])); err == nil {
				o.Write(v)
				i += 2
				continue
			}
		}
		j := i + 1
		for j < len(b) && (b[j] == ' ' || b[j] == '\t') {
			j++
		}
		if j < len(b) && b[j] == '\r' {
			j++
		}
		if j < len(b) && b[j] == '\n' {
			i = j
			continue
		}
		o.WriteByte('=')
	}
	return o.Bytes()
}

func encode64(b []byte) []byte {
	s := base64.StdEncoding.EncodeToString(b)
	var o bytes.Buffer
	o.Grow(len(s) + len(s)/38)
	for len(s) > 76 {
		o.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	o.WriteString(s)
	return o.Bytes()
}

// toUTF8 reads text in the charset it names. The copy always says utf-8, so
// no charset trick reaches the mail app.
func toUTF8(b []byte, label string, isHTML bool) string {
	if label == "" && isHTML {
		_, label, _ = charset.DetermineEncoding(b[:min(len(b), 1024)], "text/html")
		if utf8.Valid(b) {
			label = "utf-8"
		}
	}
	switch strings.ToLower(label) {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		if utf8.Valid(b) {
			return string(b)
		}
		label = "windows-1252"
	}
	r, err := charset.NewReaderLabel(label, bytes.NewReader(b))
	if err != nil {
		return strings.ToValidUTF8(string(b), "\uFFFD")
	}
	s, err := io.ReadAll(r)
	if err != nil {
		return strings.ToValidUTF8(string(b), "\uFFFD")
	}
	return strings.ToValidUTF8(string(s), "\uFFFD")
}

func partName(h textproto.MIMEHeader, params map[string]string) string {
	_, dp, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := dp["filename"]
	if name == "" {
		name = params["name"]
	}
	if d, err := (&mime.WordDecoder{CharsetReader: charset.NewReaderLabel}).DecodeHeader(name); err == nil {
		name = d
	}
	return name
}

// safeName keeps a readable file name: no folders, no invisible or
// direction-changing characters, and the ending ext when one is given.
func safeName(name, fallback, ext string) string {
	name = path.Base(strings.ReplaceAll(strings.ToValidUTF8(name, ""), "\\", "/"))
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || strings.ContainsRune(`<>:"|?*`, r) {
			return -1
		}
		return r
	}, name)
	name = strings.Trim(name, " .")
	if name == "" || name == "/" {
		name = fallback
	}
	if ext != "" && !strings.EqualFold(path.Ext(name), ext) {
		old := path.Ext(name)
		if len(old) > 1 && len(old) <= 6 {
			name = strings.TrimSuffix(name, old)
		}
		name = strings.TrimRight(name, " .") + ext
	}
	if rs := []rune(name); len(rs) > 120 {
		e := []rune(path.Ext(name))
		if len(e) > 10 {
			e = nil
		}
		name = string(rs[:120-len(e)]) + string(e)
	}
	return name
}

func contentID(v string) string {
	v = strings.TrimSpace(v)
	if len(v) < 3 || len(v) > 250 || v[0] != '<' || v[len(v)-1] != '>' {
		return ""
	}
	for _, r := range v[1 : len(v)-1] {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune(`<>"()\,;`, r) {
			return ""
		}
	}
	return v
}

func boundary() string {
	var b [18]byte
	_, _ = rand.Read(b[:])
	return "az_" + hex.EncodeToString(b[:])
}

func noBreaks(r rune) rune {
	if r == '\r' || r == '\n' || r == 0 {
		return ' '
	}
	return r
}

func ascii(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

func token(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, c := range s {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func or(a, b string) string {
	if a != "" {
		return safeName(a, b, "")
	}
	return b
}

func bannerHTML(s, link string) string {
	s = strings.ReplaceAll(html.EscapeString(strings.TrimSpace(s)), "\n", "<br>")
	if link != "" {
		l := html.EscapeString(link)
		s = strings.ReplaceAll(s, l, `<a href="mailto:`+l+`">`+l+"</a>")
	}
	return `<div style="border:1px solid #b8860b;background-color:#fff8dc;color:#222222;padding:8px;margin:0 0 12px 0;font-family:sans-serif;font-size:13px">` + s + "</div>"
}
