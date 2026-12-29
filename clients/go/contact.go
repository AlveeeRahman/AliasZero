package aliaszero

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Limits are the largest sizes a contact form may send, in characters. They
// match the JavaScript and Python packages.
var Limits = struct {
	Name, Email, Subject, Message, Fields, FieldValue int
}{Name: 100, Email: 254, Subject: 200, Message: 20000, Fields: 20, FieldValue: 500}

var (
	// emailRe is the address check every client uses. Its characters leave
	// out ASCII controls and space, DEL, the C1 controls and the Unicode
	// spaces, and its domain has no empty label: no leading, trailing or
	// double dot (RFC 5321 section 4.1.2).
	emailRe = regexp.MustCompile(`^` + addrChar + `+@` + labelChar + `+(?:\.` + labelChar + `+)+$`)
	// asRe is a support address's local part for StartAddressAs.
	asRe      = regexp.MustCompile(`^[^=` + notAddr + `]+$`)
	controlRe = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)
	breaksRe  = regexp.MustCompile(`[\r\n]+`)
	// Unicode line breaks that mail parsers treat as the end of a header.
	oddRe = regexp.MustCompile("[\u0085  ]")
)

// notAddr lists, for a character class, what no address character may be.
const (
	notAddr   = `\x00-\x20\x7f-\x{9f}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}@<>()\[\]",;:\\`
	addrChar  = `[^` + notAddr + `]`
	labelChar = `[^.` + notAddr + `]`
)

// asciiLower lowers A to Z and nothing else, as the relay compares
// addresses: Unicode folding would turn U+0130 into i and U+212A KELVIN
// SIGN into k, and so name another mailbox.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// CleanLine trims a single-line value and removes line breaks and control
// characters, so it can't start a new mail header.
func CleanLine(v string) string {
	s := strings.ToValidUTF8(v, "")
	s = breaksRe.ReplaceAllString(s, " ")
	s = oddRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(controlRe.ReplaceAllString(s, ""))
}

func cleanText(v string) string {
	s := strings.ToValidUTF8(v, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.TrimSpace(controlRe.ReplaceAllString(s, ""))
}

// Contact is what a visitor typed into a contact form.
type Contact struct {
	Name    string            `json:"name"`
	Email   string            `json:"email"`
	Subject string            `json:"subject,omitempty"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
	// Website is a honeypot. People leave it empty, so a filled one means a bot.
	Website string `json:"website,omitempty"`
}

// Clean returns a copy with every value cleaned the way the other clients do.
func (c Contact) Clean() Contact {
	out := Contact{
		Name:    CleanLine(c.Name),
		Email:   CleanLine(c.Email),
		Subject: CleanLine(c.Subject),
		Message: cleanText(c.Message),
		Website: CleanLine(c.Website),
	}
	if len(c.Fields) > 0 {
		out.Fields = make(map[string]string, len(c.Fields))
		for k, v := range c.Fields {
			out.Fields[CleanLine(k)] = CleanLine(v)
		}
	}
	return out
}

func tooLong(s string, n int) bool { return utf8.RuneCountInString(s) > n }

// Errors checks a cleaned Contact and returns one message per bad field, or
// nil when the input is fine. The messages match the other clients.
func (c Contact) Errors() map[string]string {
	e := map[string]string{}
	switch {
	case c.Name == "":
		e["name"] = "Please enter your name."
	case tooLong(c.Name, Limits.Name):
		e["name"] = fmt.Sprintf("Keep your name under %d characters.", Limits.Name)
	}
	switch {
	case c.Email == "":
		e["email"] = "Please enter your email address."
	case tooLong(c.Email, Limits.Email) || !emailRe.MatchString(c.Email):
		e["email"] = "Please enter a valid email address."
	}
	if c.Subject != "" && tooLong(c.Subject, Limits.Subject) {
		e["subject"] = fmt.Sprintf("Keep the subject under %d characters.", Limits.Subject)
	}
	switch {
	case c.Message == "":
		e["message"] = "Please write a message."
	case tooLong(c.Message, Limits.Message):
		e["message"] = fmt.Sprintf("Keep the message under %d characters.", Limits.Message)
	}
	if len(c.Fields) > Limits.Fields {
		e["fields"] = "Too many or too long extra fields."
	} else {
		for k, v := range c.Fields {
			if k == "" || tooLong(k, 100) || tooLong(v, Limits.FieldValue) {
				e["fields"] = "Too many or too long extra fields."
				break
			}
		}
	}
	if len(e) == 0 {
		return nil
	}
	return e
}

// StartAddress is the address the owner writes to, from the personal mailbox,
// to send a message to customer from the support address, for someone who has
// no conversation yet or who wrote to the personal mailbox directly:
// prefix + "new." + local + "=" + domain + "@" + supportDomain, for example
// reply+new.jane=example.org@example.com. It is "" when customer is not a
// plain address. The server checks the owner's signature before sending.
func StartAddress(prefix, supportDomain, customer string) string {
	addr := asciiLower(CleanLine(customer))
	if i := strings.LastIndexByte(addr, '<'); i >= 0 && strings.HasSuffix(addr, ">") {
		addr = addr[i+1 : len(addr)-1]
	}
	if len(addr) > Limits.Email || !emailRe.MatchString(addr) || strings.ContainsAny(prefix+supportDomain, "@ ") || supportDomain == "" {
		return ""
	}
	local, dom, _ := strings.Cut(addr, "@")
	return fitSMTP(asciiLower(prefix) + "new." + local + "=" + dom + "@" + asciiLower(supportDomain))
}

// fitSMTP returns addr when it keeps the limits of RFC 5321 section
// 4.5.3.1, counted in octets: 64 for the local part, and 254 for the
// address, which makes a path of 256 with its angle brackets. Otherwise "",
// because a mail server may refuse the address or cut it short.
func fitSMTP(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 1 || at > 64 || len(addr) > 254 {
		return ""
	}
	return addr
}

// StartAddressAs is StartAddress for writing as one chosen support address,
// named by its local part, for example "founder": the start address gets
// "=" + as before the "@", as in reply+new.jane=example.org=founder@example.com.
// Use it when the owner's mailbox answers for more than one support address.
// It is "" when StartAddress is, or when as is not a plain local part.
func StartAddressAs(prefix, supportDomain, customer, as string) string {
	s := StartAddress(prefix, supportDomain, customer)
	as = asciiLower(strings.Trim(as, " \t"))
	if s == "" || as == "" {
		return s
	}
	if !asRe.MatchString(as) {
		return ""
	}
	at := strings.LastIndexByte(s, '@')
	return fitSMTP(s[:at] + "=" + as + s[at:])
}

// SubjectStart is the Subject for a Subject start: the owner writes a new
// mail to the support address itself, for example founder@example.com, with
// this Subject, and the server sends it to customer from that address with
// the Subject subject. For example "jane@example.org: Your listing is live".
// It is "" when customer is not a plain address.
func SubjectStart(customer, subject string) string {
	addr := asciiLower(CleanLine(customer))
	if i := strings.LastIndexByte(addr, '<'); i >= 0 && strings.HasSuffix(addr, ">") {
		addr = addr[i+1 : len(addr)-1]
	}
	if len(addr) > Limits.Email || !emailRe.MatchString(addr) || fitSMTP(addr) == "" {
		return ""
	}
	return addr + ": " + CleanLine(subject)
}
