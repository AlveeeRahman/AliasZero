package relay

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"net/textproto"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// Message is a raw email split into its top-level header and its body. The
// body is kept byte for byte, so multipart structure and attachments pass
// through untouched. Only the top-level header is ever rewritten.
type Message struct {
	Header textproto.MIMEHeader
	Body   []byte
	// Incomplete means the header reader stopped at a broken line, so some
	// header lines were not read. The DKIM check still reads all of them.
	Incomplete bool
}

// ErrNoHeader means the input had no header block.
var ErrNoHeader = errors.New("message has no header")

// MaxHeaderBlock bounds a message's header block. Reading a header costs
// far more memory than its size (a 25 MiB header of short lines takes about
// 400 MB as a map), and real headers, long ARC and DKIM chains included,
// stay well under 100 KB.
const MaxHeaderBlock = 1 << 20

// ErrHeaderTooLarge means the header block is larger than MaxHeaderBlock.
var ErrHeaderTooLarge = errors.New("message header is larger than 1 MiB")

// CheckHeader refuses a message whose header block is larger than
// MaxHeaderBlock, without reading the header. The HTTP hook and the Line
// listener call it before anything parses the message.
func CheckHeader(raw []byte) error {
	if len(raw) <= MaxHeaderBlock {
		return nil
	}
	if end, _ := headerEnd(raw[:MaxHeaderBlock+4]); end < 0 || end > MaxHeaderBlock {
		return Rejected{ErrHeaderTooLarge.Error()}
	}
	return nil
}

// Parse splits a raw RFC 5322 message.
func Parse(raw []byte) (*Message, error) {
	end, sep := headerEnd(raw)
	if end < 0 {
		return nil, ErrNoHeader
	}
	if end > MaxHeaderBlock {
		return nil, ErrHeaderTooLarge
	}
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw[:end+sep])))
	h, err := r.ReadMIMEHeader()
	if err != nil && len(h) == 0 {
		return nil, fmt.Errorf("read header: %w", err)
	}
	return &Message{Header: h, Body: raw[end+sep:], Incomplete: err != nil}, nil
}

// headerEnd finds the blank line that ends the header, the same way the
// header reader and the DKIM check do: a line that is empty once its CR is
// trimmed. So LF CR LF ends the header too, and the body we relay starts
// where the signed body starts.
func headerEnd(raw []byte) (int, int) {
	best, size := -1, 0
	for _, sep := range []string{"\r\n\r\n", "\n\r\n", "\n\n"} {
		if i := bytes.Index(raw, []byte(sep)); i >= 0 && (best < 0 || i < best) {
			best, size = i, len(sep)
		}
	}
	return best, size
}

// MessageIDs returns the ids in a Message-ID, In-Reply-To or References value,
// each with its angle brackets.
func MessageIDs(v string) []string {
	var ids []string
	for {
		i := strings.IndexByte(v, '<')
		if i < 0 {
			return ids
		}
		j := strings.IndexByte(v[i:], '>')
		if j < 0 {
			return ids
		}
		id := v[i : i+j+1]
		if len(id) > 2 && !strings.ContainsAny(id, " \t") {
			ids = append(ids, id)
		}
		v = v[i+j+1:]
	}
}

// NewMessageID makes an id under domain.
func NewMessageID(domain string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "<" + hex.EncodeToString(b) + "@" + domain + ">"
}

// contentHeaders are the only top-level headers copied from an incoming
// message into one we send. Everything else, including Received, DKIM and
// the sender's own addresses, is dropped.
var contentHeaders = []string{"Mime-Version", "Content-Type", "Content-Transfer-Encoding", "Content-Language", "Content-Disposition"}

// Outgoing is the header of a message we send. Body comes from the message
// being relayed.
type Outgoing struct {
	From       *mail.Address
	To         *mail.Address
	Cc         []*mail.Address
	ReplyTo    *mail.Address
	Subject    string // as found in the source header, possibly RFC 2047 encoded
	Date       time.Time
	MessageID  string
	InReplyTo  string
	References []string
	Extra      [][2]string // extra headers, such as X-AliasZero-From
}

// maxWord is the longest id or unbroken word Build writes into a header. A
// header line may not pass 998 characters (RFC 5322 section 2.1.1), and fold
// can only break a line at spaces.
const maxWord = 900

// shortID returns id, or "" when it is too long to write.
func shortID(id string) string {
	if len(id) > maxWord {
		return ""
	}
	return id
}

// Build writes the outgoing message: our header, then the content headers
// and body of src. An id over maxWord characters is left out.
func (o Outgoing) Build(src *Message) []byte {
	var b bytes.Buffer
	put := func(k, v string) {
		if v == "" {
			return
		}
		if unstructured(k) {
			v = encodeText(clean(v))
		}
		b.WriteString(fold(k + ": " + clean(v)))
		b.WriteString("\r\n")
	}
	put("From", formatAddress(o.From))
	put("To", formatAddress(o.To))
	var cc []string
	for _, a := range o.Cc {
		cc = append(cc, formatAddress(a))
	}
	put("Cc", strings.Join(cc, ", "))
	if o.ReplyTo != nil {
		put("Reply-To", formatAddress(o.ReplyTo))
	}
	put("Subject", o.Subject)
	put("Date", o.Date.Format(time.RFC1123Z))
	put("Message-ID", shortID(o.MessageID))
	put("In-Reply-To", shortID(o.InReplyTo))
	var refs []string
	for _, id := range o.References {
		if id = shortID(id); id != "" {
			refs = append(refs, id)
		}
	}
	put("References", strings.Join(refs, " "))
	for _, kv := range o.Extra {
		put(kv[0], kv[1])
	}
	copied := false
	// RFC 2045 section 4: MIME content fields come with MIME-Version, also
	// when the source left it out.
	if len(src.Header.Values("Mime-Version")) == 0 {
		for _, k := range contentHeaders {
			if k != "Mime-Version" && len(src.Header.Values(k)) > 0 {
				put("MIME-Version", "1.0")
				break
			}
		}
	}
	for _, k := range contentHeaders {
		for _, v := range src.Header.Values(k) {
			put(k, asciiParams(k, clean(v)))
			copied = true
		}
	}
	if !copied {
		put("Mime-Version", "1.0")
		put("Content-Type", "text/plain; charset=utf-8")
	}
	b.WriteString("\r\n")
	b.Write(src.Body)
	return b.Bytes()
}

// asciiParams rewrites a Content-Type or Content-Disposition value whose
// parameters hold raw UTF-8, such as a filename from an RFC 6532 sender, or
// a word too long for fold, into RFC 2231 parameters. Without that the
// forward could not go to a server that has no SMTPUTF8 (RFC 6531 section
// 3.2), and smtpout refuses it, or fold would cut the name. A long value is
// split into RFC 2231 section 3 continuations, so no word passes maxWord.
// A value that needs neither, does not parse, or already has an RFC 2231
// parameter is kept as it is: mime.ParseMediaType drops a parameter in a
// charset it does not know.
func asciiParams(k, v string) string {
	if k != "Content-Type" && k != "Content-Disposition" {
		return v
	}
	if isASCII(v) && !hasLongWord(v) {
		return v
	}
	if rfc2231Param.MatchString(v) {
		return v
	}
	mt, params, err := mime.ParseMediaType(v)
	if err != nil || !isASCII(mt) {
		return v
	}
	names := make([]string, 0, len(params))
	for n, val := range params {
		if !isASCII(n) || strings.ContainsAny(n, " \t*'%=;\"") || len(n) > maxWord-100 || !utf8.ValidString(val) {
			return v
		}
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(mt)
	for _, n := range names {
		val := params[n]
		if one := mime.FormatMediaType("a/b", map[string]string{n: val}); isASCII(val) && one != "" && !hasLongWord(one) {
			b.WriteString(strings.TrimPrefix(one, "a/b"))
			continue
		}
		parts := rfc2231Parts(val)
		if len(parts) == 1 {
			fmt.Fprintf(&b, "; %s*=utf-8''%s", n, parts[0])
			continue
		}
		for i, part := range parts {
			if i == 0 {
				fmt.Fprintf(&b, "; %s*0*=utf-8''%s", n, part)
			} else {
				fmt.Fprintf(&b, "; %s*%d*=%s", n, i, part)
			}
		}
	}
	return b.String()
}

// rfc2231Param finds a parameter already in RFC 2231 form, or any other
// name with a star in it, such as name*0= or name*1*=. ParseMediaType drops
// a continuation with a gap and allows whitespace before the =.
var rfc2231Param = regexp.MustCompile(`\*[^ \t=;"]*[ \t]*=`)

// hasLongWord reports whether fold, which breaks only at spaces, would cut
// a word of v.
func hasLongWord(v string) bool {
	for _, w := range strings.Split(v, " ") {
		if len(w) > maxWord {
			return true
		}
	}
	return false
}

// rfc2231PartLen is how many bytes of a percent encoded value go in one
// continuation, so a folded line stays near the 78 characters RFC 5322
// section 2.1.1 asks for.
const rfc2231PartLen = 60

// rfc2231Parts percent encodes v as RFC 2231 section 4 asks, keeping the
// attribute-char set of RFC 5987 section 3.2.1 as it is, and splits it into
// parts (RFC 2231 section 3). A part never breaks a %XX or the bytes of one
// UTF-8 character, since some readers decode each part on its own.
func rfc2231Parts(v string) []string {
	var parts []string
	var b strings.Builder
	for _, r := range v {
		var tok string
		if r < utf8.RuneSelf && (r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$&+-.^_`|~", r)) {
			tok = string(r)
		} else {
			for _, c := range []byte(string(r)) {
				tok += fmt.Sprintf("%%%02X", c)
			}
		}
		if b.Len()+len(tok) > rfc2231PartLen {
			parts = append(parts, b.String())
			b.Reset()
		}
		b.WriteString(tok)
	}
	return append(parts, b.String())
}

// formatAddress encodes a non-ASCII display name, unlike mail.Address.String
// it keeps plain ASCII names unquoted when they are safe.
func formatAddress(a *mail.Address) string {
	if a == nil {
		return ""
	}
	if a.Name == "" {
		return "<" + smtpout.QuoteAddress(a.Address) + ">"
	}
	return a.String()
}

// unstructured reports whether the field k, as Build writes it, holds free
// text: Subject, and the X- fields the relay adds (RFC 5322 sections 3.6.5
// and 3.6.8). The trace field authctx.Header is read back by our own sender,
// so it is left as it is.
func unstructured(k string) bool {
	return strings.EqualFold(k, "Subject") ||
		len(k) > 2 && strings.EqualFold(k[:2], "X-") && !strings.EqualFold(k, authctx.Header)
}

// encodeText RFC 2047 encodes free header text that is not ASCII. RFC 6531
// section 3.2: a message with raw UTF-8 in its header may not go to a server
// that does not offer SMTPUTF8, and Build runs before the server is known.
// Encoded words already in v are decoded first, so none is encoded twice. An
// ASCII value is returned as it is. The words come from Go's mime package,
// as mail.Address.String does for a display name.
func encodeText(v string) string {
	ascii := true
	for i := 0; i < len(v); i++ {
		if v[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return v
	}
	if dec, err := new(mime.WordDecoder).DecodeHeader(v); err == nil {
		return mime.QEncoding.Encode("utf-8", strings.ToValidUTF8(dec, "\uFFFD"))
	}
	// An encoded word in a charset Go does not know stays as it is, so the
	// owner's mail program can still decode it (RFC 2047 section 6). Only the
	// runs of words with raw 8-bit bytes are encoded, each run as one word so
	// the spaces inside it survive. RFC 2047 section 6.2 drops the whitespace
	// between two adjacent encoded words, so the spaces between a run and a
	// kept encoded word before or after it go inside the run's encoded word,
	// where section 5 lets a Q word carry them. Empty words, from two spaces
	// in a row, are whitespace and not words.
	words := strings.Split(v, " ")
	var out []string
	for i := 0; i < len(words); {
		if words[i] == "" || isASCII(words[i]) {
			out = append(out, words[i])
			i++
			continue
		}
		// The run takes the next raw words, with any empty words between them.
		j := i + 1
		for {
			k := j
			for k < len(words) && words[k] == "" {
				k++
			}
			if k == len(words) || isASCII(words[k]) {
				break
			}
			j = k + 1
		}
		run := strings.Join(words[i:j], " ")
		// Spaces before the run, when a kept encoded word comes before them.
		n := 0
		for n < len(out) && out[len(out)-1-n] == "" {
			n++
		}
		if n < len(out) && isEncodedWord(out[len(out)-1-n]) {
			out = out[:len(out)-n]
			run = strings.Repeat(" ", n+1) + run
		}
		// Spaces after the run, when a kept encoded word comes after them.
		k := j
		for k < len(words) && words[k] == "" {
			k++
		}
		if k < len(words) && isEncodedWord(words[k]) {
			run += strings.Repeat(" ", k-j+1)
			j = k
		}
		out = append(out, mime.QEncoding.Encode("utf-8", strings.ToValidUTF8(run, "\uFFFD")))
		i = j
	}
	return strings.Join(out, " ")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isEncodedWord(w string) bool {
	return strings.HasPrefix(w, "=?") && strings.HasSuffix(w, "?=") && strings.Count(w, "?") >= 4
}

// clean removes line breaks so a value cannot start a new header.
func clean(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(v)
}

// fold breaks a header line at spaces so no line passes 78 characters where
// it can be helped. RFC 5322 allows 998, so a long word is left whole up to
// maxWord characters; past that its middle is taken out, see cutMiddle.
func fold(line string) string {
	if len(line) <= 78 {
		return line
	}
	var b strings.Builder
	n := 0
	for i, w := range strings.Split(line, " ") {
		if len(w) > maxWord {
			w = cutMiddle(w)
		}
		if i > 0 {
			if n+1+len(w) > 78 {
				b.WriteString("\r\n ")
				n = 1
			} else {
				b.WriteByte(' ')
				n++
			}
		}
		b.WriteString(w)
		n += len(w)
	}
	return b.String()
}

// keepTail is how much of the end of an over-long word fold keeps: a whole
// domain (RFC 1035 section 2.3.4 allows 253 octets) and the characters
// around it.
const keepTail = 260

// cutMiddle shortens a word over maxWord by taking out its middle, so its
// end stays: in an address that is the "@domain" the owner needs to see who
// wrote, whatever the local part's length.
func cutMiddle(w string) string {
	head := maxWord - keepTail - 3
	for head > 0 && !utf8.RuneStart(w[head]) {
		head--
	}
	tail := len(w) - keepTail
	for tail < len(w) && !utf8.RuneStart(w[tail]) {
		tail++
	}
	return w[:head] + "..." + w[tail:]
}

// maxNameRunes caps a display name shown to the owner.
const maxNameRunes = 64

// DisplayName decodes an RFC 2047 name for showing in another header. Format
// characters (bidi overrides and isolates, zero width spaces) are dropped,
// because they can make the name read as something else beside the real
// address (Unicode TR #36 sections 2.4, 2.5 and 2.9.2). ZWJ and ZWNJ are the exception,
// see cleanName. Line and paragraph separators and controls become a space.
// The name is cut to maxNameRunes runes, and a joiner the cut leaves at the
// end is dropped. A name with nothing left shows the address.
func DisplayName(a *mail.Address) string {
	name := a.Name
	if dec, err := new(mime.WordDecoder).DecodeHeader(name); err == nil {
		name = dec
	}
	name = cleanName(name)
	if utf8.RuneCountInString(name) > maxNameRunes {
		name = strings.TrimRight(string([]rune(name)[:maxNameRunes]), "\u200c\u200d")
	}
	if name = strings.TrimSpace(name); name == "" {
		return a.Address
	}
	return name
}

// cleanName drops format characters, turns separators and controls into a
// space and squeezes spaces. A joiner (ZWJ U+200D or ZWNJ U+200C) is the one
// format character kept, and only when the runes right before and after it
// in the input are both visible: not a space, separator, control or format
// character. So a joiner next to another joiner, next to a space or at
// either end is dropped, and two joiners in a row both go.
//
// This is looser than the CONTEXTJ rules for domains (RFC 5892 appendix A.1
// and A.2) on purpose. A display name is not a domain, and Unicode uses ZWJ
// between emoji in ZWJ sequences such as the family emoji (UTS #51),
// which those rules would refuse. The cost is that a joiner between
// two Latin letters is kept too, where it does nothing. Keeping a joiner
// only inside emoji sequences and joining scripts would need the Unicode
// emoji and joining type tables, so the rule stays this simple one.
func cleanName(name string) string {
	rs := []rune(name)
	visible := func(i int) bool {
		return i >= 0 && i < len(rs) && !unicode.IsSpace(rs[i]) &&
			!unicode.In(rs[i], unicode.Cf, unicode.Cc, unicode.Zl, unicode.Zp)
	}
	var b strings.Builder
	space := false
	for i, r := range rs {
		switch {
		case (r == '\u200c' || r == '\u200d') && visible(i-1) && visible(i+1):
		case unicode.In(r, unicode.Cf):
			continue
		case unicode.In(r, unicode.Cc, unicode.Zl, unicode.Zp) || unicode.IsSpace(r):
			if !space {
				b.WriteByte(' ')
				space = true
			}
			continue
		}
		b.WriteRune(r)
		space = false
	}
	return b.String()
}
