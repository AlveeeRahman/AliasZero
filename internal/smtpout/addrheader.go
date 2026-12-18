package smtpout

import (
	"bytes"
	"fmt"
	"net/mail"
	"net/textproto"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// addressFields are the header fields that hold addresses (RFC 5322
// sections 3.6.2, 3.6.3 and 3.6.6).
var addressFields = map[string]bool{
	"from": true, "sender": true, "reply-to": true, "to": true, "cc": true, "bcc": true,
	"resent-from": true, "resent-sender": true, "resent-to": true, "resent-cc": true, "resent-bcc": true,
	// Fields from other standards and common use that also carry
	// addresses: RFC 8098 section 2.1, RFC 2076 and the mail-followup draft.
	"disposition-notification-to": true, "return-receipt-to": true, "mail-followup-to": true, "mail-reply-to": true,
}

// onceFields may appear at most once (RFC 5322 section 3.6). A second From,
// Sender or Reply-To is a known way to make a signer, a filter and a mail
// app each read a different author or answer address, so it is refused
// rather than guessed at. A second To or Cc only names more readers, and
// Postfix and Exim pass it, so it is left as it is.
var onceFields = map[string]bool{"from": true, "sender": true, "reply-to": true}

// headerError is the refusal for a header section that can't be read one
// way only. It is final (5xx): the message itself is at fault, so every
// sending mode refuses it the same way, and the sender gets it back as a
// bounce or a delivery notice instead of the mail going out in a form two
// programs could read differently.
func headerError(format string, a ...any) error {
	return &textproto.Error{Code: 554, Msg: "5.6.0 " + fmt.Sprintf(format, a...)}
}

// AddressHeaders makes the header section of data safe to send. Lines end
// in CRLF afterwards. In every address field, each domain is written in its
// ASCII form (RFC 5890), so the mail needs no SMTPUTF8 when only a domain
// is non-ASCII (RFC 6531 section 3.2, RFC 6532). White space, line folds
// and comments between the '@' and the domain are dropped: they carry no
// meaning there (RFC 5322 sections 3.2.2 and 4.4), and a domain that does
// not follow the '@' right away is one the conversion would miss.
//
// A header section that still can't be read one way only is refused with
// 554 5.6.0, as Exim's "verify = header_syntax" does: a line that is
// neither a field nor a fold, a field named twice that may appear once, an
// unclosed quoted string, comment or domain literal, a control character
// or an address with no domain in an address field, a domain that is not a
// valid name (IDNA2008), or a field Go's mail parser reads as other
// addresses than this scan finds. The scan and the parser have to agree on
// every domain, so no receiver can be shown one address while the mail is
// sent with another.
func AddressHeaders(data []byte) ([]byte, error) {
	data = crlfLines(data)
	end := bytes.Index(data, []byte("\r\n\r\n"))
	if end < 0 {
		// Header only, with no body: the whole message is the header.
		if bytes.HasSuffix(data, []byte("\r\n")) {
			end = len(data) - 2
		} else {
			end = len(data)
		}
	}
	head := data[:end]
	if end+2 <= len(data) {
		head = data[:end+2]
	}
	var out bytes.Buffer
	var field bytes.Buffer
	name := ""
	seen := map[string]bool{}
	flush := func() error {
		if field.Len() == 0 {
			return nil
		}
		defer field.Reset()
		if !addressFields[name] {
			out.Write(field.Bytes())
			return nil
		}
		if onceFields[name] {
			if seen[name] {
				return headerError("the %s field appears more than once", fieldTitle(name))
			}
			seen[name] = true
		}
		f, err := addressField(name, field.String())
		if err != nil {
			return err
		}
		out.WriteString(f)
		return nil
	}
	for _, line := range bytes.SplitAfter(head, []byte("\r\n")) {
		if len(line) == 0 {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if name == "" && field.Len() == 0 {
				return nil, headerError("the header starts with a folded line that belongs to no field")
			}
			// RFC 5322 section 3.2.2: a folded line holds more than white
			// space. Some readers take a blank one as the header's end.
			if len(bytes.Trim(line, " \t\r\n")) == 0 {
				return nil, headerError("the header has a folded line with nothing on it")
			}
			field.Write(line)
			continue
		}
		if err := flush(); err != nil {
			return nil, err
		}
		i := bytes.IndexByte(line, ':')
		if i <= 0 {
			return nil, headerError("a header line is not a field (RFC 5322 section 2.2)")
		}
		// RFC 5322 section 4.5 allows white space before the colon in the
		// obsolete syntax. It is dropped, so every reader sees the name.
		n := bytes.TrimRight(line[:i], " \t")
		if !validFieldName(n) {
			return nil, headerError("a header line is not a field (RFC 5322 section 2.2)")
		}
		name = strings.ToLower(string(n))
		field.Write(n)
		field.Write(line[i:])
	}
	if err := flush(); err != nil {
		return nil, err
	}
	out.Write(data[len(head):])
	return out.Bytes(), nil
}

// validFieldName reports whether n is a field name: printable ASCII other
// than ':' (RFC 5322 section 3.6.8).
func validFieldName(n []byte) bool {
	for _, c := range n {
		if c < 33 || c > 126 || c == ':' {
			return false
		}
	}
	return len(n) > 0
}

func fieldTitle(name string) string { return textproto.CanonicalMIMEHeaderKey(name) }

// addressField rewrites one address field (its name, value and folds) as
// AddressHeaders says, or refuses it.
func addressField(name, f string) (string, error) {
	title := fieldTitle(name)
	colon := strings.IndexByte(f, ':')
	var b strings.Builder
	b.WriteString(f[:colon+1])
	quoted, depth, angle := false, 0, false
	var domains []string
	// rewritten is set when the scan changed the field. Only then must Go's
	// parser read it the same way, because only then could a wrong reading
	// convert the wrong text.
	rewritten := false
	v := f[colon+1:]
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\r' {
			// Only a fold (CRLF then a space or tab) or the field's own
			// line end may stand here.
			if i+1 < len(v) && v[i+1] == '\n' && (i+2 == len(v) || v[i+2] == ' ' || v[i+2] == '\t') {
				b.WriteString("\r\n")
				i++
				continue
			}
			return "", headerError("the %s field holds a line break that is not a fold", title)
		}
		if c == '\n' || c == 0x7f || c < 0x20 && c != '\t' {
			return "", headerError("the %s field holds a control character", title)
		}
		switch {
		case c == '\\' && (quoted || depth > 0):
			if i+1 >= len(v) || v[i+1] == '\r' {
				return "", headerError("the %s field ends inside an escape", title)
			}
			b.WriteByte(c)
			i++
			b.WriteByte(v[i])
			continue
		case c == '"' && depth == 0:
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case depth > 0:
		case c == ')':
			return "", headerError("the %s field closes a comment it never opened", title)
		case c == '<':
			if angle {
				return "", headerError("the %s field opens an address inside another", title)
			}
			angle = true
		case c == '>':
			angle = false
		case c == '@':
			b.WriteByte(c)
			// Skip white space, folds and comments up to the domain.
			j := i + 1
			for j < len(v) {
				switch {
				case v[j] == ' ' || v[j] == '\t':
					j++
				case v[j] == '\r' && j+2 < len(v) && v[j+1] == '\n' && (v[j+2] == ' ' || v[j+2] == '\t'):
					j += 3
				case v[j] == '(':
					k, ok := skipComment(v, j)
					if !ok {
						return "", headerError("the %s field has an unclosed comment", title)
					}
					j = k
				default:
					goto domain
				}
			}
		domain:
			if j != i+1 {
				rewritten = true
			}
			if j < len(v) && v[j] == '[' {
				k := strings.IndexByte(v[j:], ']')
				if k < 0 {
					return "", headerError("the %s field has an unclosed domain literal", title)
				}
				d := v[j : j+k+1]
				for x := 1; x < len(d)-1; x++ {
					if c := d[x]; c < ' ' || c == 0x7f || c == '\\' || c == '[' {
						return "", headerError("the %s field has a domain literal that is not valid", title)
					}
				}
				b.WriteString(d)
				domains = append(domains, d)
				i = j + k
				continue
			}
			k := j
			for k < len(v) && !strings.ContainsRune(" \t\r\n>,;:()\"<[]@\\", rune(v[k])) {
				k++
			}
			d := v[j:k]
			if d == "" {
				return "", headerError("the %s field has an address with no domain", title)
			}
			if !isASCIIString(d) {
				a, err := idna.Lookup.ToASCII(d)
				if err != nil || a == "" {
					return "", headerError("the %s field has a domain that is not a valid domain name", title)
				}
				d = a
				rewritten = true
			}
			b.WriteString(d)
			domains = append(domains, d)
			i = k - 1
			continue
		}
		b.WriteByte(c)
	}
	switch {
	case quoted:
		return "", headerError("the %s field has an unclosed quoted string", title)
	case depth > 0:
		return "", headerError("the %s field has an unclosed comment", title)
	case angle:
		return "", headerError("the %s field has an unclosed address", title)
	}
	out := b.String()
	if !rewritten && isASCIIString(f) && !onceFields[name] {
		// Left as it came: an ASCII field holds no Unicode domain, and an
		// odd but balanced list (an obsolete form, a name with a comma)
		// reads as the sender wrote it, as Postfix and Exim pass it.
		return out, nil
	}
	value := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(out[colon+1:], "\r\n ", " "), "\r\n\t", "\t"))
	if len(domains) == 0 {
		// No domain at all, such as an empty field, "MAILER-DAEMON" or an
		// empty group: there is nothing to convert or to read two ways.
		return out, nil
	}
	if value == "" {
		return "", headerError("the %s field cannot be read", title)
	}
	list, err := mail.ParseAddressList(value)
	if err != nil {
		return "", headerError("the %s field cannot be read as a list of addresses", title)
	}
	// The scan and Go's parser must see the same addresses, in the same
	// order. If they differ, two programs would read the field two ways.
	if len(list) != len(domains) {
		return "", headerError("the %s field cannot be read one way only", title)
	}
	for n, a := range list {
		at := strings.LastIndexByte(a.Address, '@')
		if at < 0 || !strings.EqualFold(a.Address[at+1:], domains[n]) || !isASCIIString(a.Address[at+1:]) {
			return "", headerError("the %s field cannot be read one way only", title)
		}
	}
	return out, nil
}

// skipComment returns the index after the comment that starts at v[i].
func skipComment(v string, i int) (int, bool) {
	depth := 0
	for ; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return i, false
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// crlfLines ends every line in CRLF: a bare LF becomes CRLF. CanonicalLines
// has already done the same for a bare CR.
func crlfLines(b []byte) []byte {
	n := 0
	for i, c := range b {
		if c == '\n' && (i == 0 || b[i-1] != '\r') {
			n++
		}
	}
	if n == 0 {
		return b
	}
	out := make([]byte, 0, len(b)+n)
	for i, c := range b {
		if c == '\n' && (i == 0 || b[i-1] != '\r') {
			out = append(out, '\r')
		}
		out = append(out, c)
	}
	return out
}

// CheckEnvelope refuses an envelope address that could be read as more
// than one address or carry its own SMTP parameters. MAIL FROM and RCPT TO
// write the address between '<' and '>' (RFC 5321 section 4.1.2), so a '>',
// a space or a line break in it would end the path early and let the rest
// pass as a parameter or a new command. The relay sends only addresses it
// read itself, so this is the sender's own last check, for every caller.
// from may be empty (the null reverse-path of a notice).
func CheckEnvelope(from string, rcpt string) error {
	if from != "" && !envelopeAddress(from) {
		return &textproto.Error{Code: 553, Msg: "5.1.7 the sender address is not a single valid mailbox"}
	}
	if !envelopeAddress(rcpt) {
		return &textproto.Error{Code: 553, Msg: "5.1.3 the recipient address is not a single valid mailbox"}
	}
	return nil
}

// envelopeAddress follows the Mailbox rule of RFC 5321 section 4.1.2,
// with UTF-8 allowed as RFC 6531 section 3.3 allows it. A quoted local
// part may hold an '@' or a space, but never '<' or '>', so no reading of
// the command line can end the path early.
func envelopeAddress(a string) bool {
	if !utf8.ValidString(a) {
		return false
	}
	at := strings.LastIndexByte(a, '@')
	if at <= 0 || at == len(a)-1 {
		return false
	}
	return localPart(a[:at]) && noOddRunes(a[:at]) && envelopeDomain(a[at+1:])
}

// noOddRunes refuses a non-ASCII control or space in a local part (such as
// U+0085, U+00A0 or U+3000). RFC 6531 allows UTF-8 there, but a reader
// that takes such a letter as a space or a line end would read another
// address.
func noOddRunes(s string) bool {
	for _, r := range s {
		if r >= 0x80 && (unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Zs, r) || r == 0x2028 || r == 0x2029 || r == 0xfeff || (r >= 0x200b && r <= 0x200f)) {
			return false
		}
	}
	return true
}

func localPart(l string) bool {
	if l[0] == '"' {
		if len(l) < 2 || l[len(l)-1] != '"' {
			return false
		}
		in := l[1 : len(l)-1]
		for i := 0; i < len(in); i++ {
			c := in[i]
			if c == '\\' {
				i++
				if i == len(in) {
					return false
				}
				c = in[i]
			} else if c == '"' {
				return false
			}
			if c < ' ' || c == 0x7f || c == '<' || c == '>' {
				return false
			}
		}
		return true
	}
	// Dots in odd places (obsolete local parts, still given out by some
	// mobile carriers) can't end the path, so they are taken as Postfix
	// takes them.
	for i := 0; i < len(l); i++ {
		if c := l[i]; c <= ' ' || c == 0x7f || strings.IndexByte("<>\"\\(),;:@[]", c) >= 0 {
			return false
		}
	}
	return true
}

func envelopeDomain(d string) bool {
	if d[0] == '[' {
		if len(d) < 3 || d[len(d)-1] != ']' {
			return false
		}
		d = d[1 : len(d)-1]
		for i := 0; i < len(d); i++ {
			if c := d[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("[]\\<>\"", c) >= 0 {
				return false
			}
		}
		return true
	}
	// A domain name goes on the wire in ASCII (WireAddress), so any other
	// byte here is one that could be read two ways.
	for i := 0; i < len(d); i++ {
		if c := d[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("<>\"\\(),;:@[]", c) >= 0 {
			return false
		}
	}
	return true
}

// WireAddress gives addr in the form it takes in an SMTP command: the local
// part quoted where it must be (QuoteAddress) and a domain name in its
// ASCII form (RFC 5890, RFC 6531 section 3.2). A domain that is not a
// valid IDNA2008 name has no such form and is an error. An empty address
// (the null sender) and an address literal are kept as they are.
func WireAddress(addr string) (string, error) {
	if addr == "" {
		return "", nil
	}
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", fmt.Errorf("%q is not a mailbox", addr)
	}
	d := addr[at+1:]
	if d[0] != '[' && !isASCIIString(d) {
		a, err := idna.Lookup.ToASCII(strings.TrimSuffix(d, "."))
		if err != nil || a == "" {
			return "", fmt.Errorf("%q has no valid domain name", addr)
		}
		d = a
	}
	return QuoteAddress(addr[:at+1] + d), nil
}

// QuoteAddress writes addr with its local part quoted when it is not a
// dot-atom, as RFC 5321 section 4.1.2 and RFC 5322 section 3.4.1 need.
// Throughout AliasZero an address is held as Go's mail parser returns it,
// with a quoted local part unquoted: "john doe"@example.com is held as
// john doe@example.com. So addr is always read that way, and quotes in it
// are part of the mailbox name, never quoting. Call it once, where the
// address is written into a command or a header. An address with no '@' is
// returned as it is.
func QuoteAddress(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return addr
	}
	local := addr[:at]
	plain := true
	for i := 0; i < len(local); i++ {
		if c := local[i]; c < 0x80 && !atext(c) && c != '.' {
			plain = false
			break
		}
	}
	if plain {
		return addr
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(local); i++ {
		if c := local[i]; c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(local[i])
	}
	b.WriteByte('"')
	b.WriteString(addr[at:])
	return b.String()
}

// atext reports whether c is an atext character of RFC 5322 section 3.2.3.
func atext(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("!#$%&'*+-/=?^_`{|}~", c) >= 0
}
