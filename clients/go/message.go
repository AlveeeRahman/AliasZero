package aliaszero

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"mime"
	"sort"
	"strings"
	"time"
)

// BuiltMessage is a raw RFC 5322 message ready for Client.Send.
type BuiltMessage struct {
	Raw          []byte
	MessageID    string
	EnvelopeFrom string
	EnvelopeTo   string
}

// BuildOptions controls BuildContactMessage.
type BuildOptions struct {
	// To is the support address, for example support@example.com.
	To string
	// MessageIDDomain is used in the Message-ID. It defaults to the domain of To.
	MessageIDDomain string
	// DefaultSubject is used when the form has no subject. It defaults to "Contact form".
	DefaultSubject string
	// Date defaults to now.
	Date time.Time
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func encodeWord(s string) string {
	if isASCII(s) {
		return s
	}
	return mime.BEncoding.Encode("UTF-8", s)
}

func formatAddress(name, addr string) string {
	n := CleanLine(name)
	switch {
	case n == "":
		return "<" + addr + ">"
	case !isASCII(n):
		return encodeWord(n) + " <" + addr + ">"
	default:
		r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
		return `"` + r.Replace(n) + `" <` + addr + ">"
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("aliaszero: no randomness: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// BuildContactMessage turns a checked, cleaned Contact into a plain-text
// message in the shape AliasZero forwards as customer mail. Extra fields are
// listed under the message, sorted by name.
func BuildContactMessage(c Contact, o BuildOptions) BuiltMessage {
	to := CleanLine(o.To)
	domain := o.MessageIDDomain
	if domain == "" {
		if i := strings.LastIndexByte(to, '@'); i >= 0 {
			domain = to[i+1:]
		} else {
			domain = "localhost"
		}
	}
	id := "<" + randomHex(16) + "@" + domain + ">"
	subject := CleanLine(c.Subject)
	if subject == "" {
		subject = o.DefaultSubject
	}
	if subject == "" {
		subject = "Contact form"
	}
	date := o.Date
	if date.IsZero() {
		date = time.Now()
	}

	text := strings.ReplaceAll(strings.ReplaceAll(c.Message, "\r\n", "\n"), "\r", "\n")
	if len(c.Fields) > 0 {
		keys := make([]string, 0, len(c.Fields))
		for k := range c.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		text += "\n\n--"
		for _, k := range keys {
			text += "\n" + CleanLine(k) + ": " + CleanLine(c.Fields[k])
		}
	}
	enc := base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(text, "\n", "\r\n") + "\r\n"))
	var body strings.Builder
	for len(enc) > 76 {
		body.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	body.WriteString(enc + "\r\n")

	headers := []string{
		"From: " + formatAddress(c.Name, c.Email),
		"To: <" + to + ">",
		"Subject: " + encodeWord(subject),
		"Date: " + date.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700"),
		"Message-ID: " + id,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: base64",
	}
	raw := strings.Join(headers, "\r\n") + "\r\n\r\n" + body.String()
	return BuiltMessage{Raw: []byte(raw), MessageID: id, EnvelopeFrom: c.Email, EnvelopeTo: to}
}
