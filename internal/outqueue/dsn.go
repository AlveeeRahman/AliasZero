package outqueue

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// DSN builds the delivery status notification (RFC 3464) for a queued mail:
// a multipart/report with a human-readable part, a message/delivery-status
// part and the original headers as text/rfc822-headers. It must be sent
// with an empty envelope sender, MAIL FROM:<> (RFC 3464 section 2, RFC 5321
// section 4.5.5), so a failure of the notice itself can never cause another
// notice. domain is the relay's own domain, which names the reporting MTA
// and signs the notice. to is the mailbox told.
func DSN(domain, to string, q store.Queued, n Notice, err error, now time.Time) []byte {
	action, subject, what := "delayed", "Delivery delayed", "AliasZero keeps trying. To stop, run: aliaszero queue drop "+q.ID
	switch n {
	case Failed:
		action, subject, what = "failed", "Delivery failed", "AliasZero has stopped trying and removed it."
	case StoppedKept:
		action, subject, what = "failed", "Delivery failed, copy kept",
			"The receiving server refused it for good, so AliasZero stopped trying. The copy is kept: "+
				"fix the cause and run aliaszero queue retry "+q.ID+", or remove it with aliaszero queue drop "+q.ID+"."
	}
	status, diag, reply := statusOf(err, action == "failed")
	boundary := "az-dsn-" + randHex(12)
	date := now.UTC().Format(time.RFC1123Z)

	var b bytes.Buffer
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...); b.WriteString("\r\n") }
	w("From: Mail Delivery System <mailer-daemon@%s>", domain)
	w("To: <%s>", oneLine(to))
	w("Subject: %s", subject)
	w("Date: %s", date)
	w("Message-ID: <dsn.%s.%s@%s>", q.ID, randHex(6), domain)
	w("Auto-Submitted: auto-replied")
	w("MIME-Version: 1.0")
	w("Content-Type: multipart/report; report-type=delivery-status; boundary=\"%s\"", boundary)
	w("")
	w("--%s", boundary)
	w("Content-Type: text/plain; charset=utf-8")
	w("")
	w("A message from %s to %s could not be delivered since %s, after %d tries.", oneLine(q.From), oneLine(q.Rcpt), q.Created.UTC().Format(time.RFC1123Z), q.Tries+1)
	w("")
	w("The last answer was: %s", diag)
	w("")
	w("%s", what)
	w("")
	w("--%s", boundary)
	w("Content-Type: message/delivery-status")
	w("")
	w("Reporting-MTA: dns; %s", domain)
	w("Arrival-Date: %s", q.Created.UTC().Format(time.RFC1123Z))
	w("")
	// An address with non-ASCII letters uses the utf-8 address type in its
	// 7-bit utf-8-addr-xtext form, which a message/delivery-status part
	// must use (RFC 6533 section 3, item 3), since rfc822 takes ASCII only.
	if strings.IndexFunc(q.Rcpt, func(r rune) bool { return r >= 0x80 }) >= 0 {
		w("Final-Recipient: utf-8; %s", utf8AddrXtext(oneLine(q.Rcpt)))
	} else {
		w("Final-Recipient: rfc822; %s", oneLine(q.Rcpt))
	}
	w("Action: %s", action)
	w("Status: %s", status)
	// RFC 3464 section 2.3.5: Remote-MTA names the MTA that gave the answer.
	// Section 2.3.6: Diagnostic-Code is the code the remote MTA sent, so its
	// type smtp only fits a real SMTP reply. A connection, TLS or DNS failure
	// is described in the text part alone. Stalwart's queue/dsn.rs does the
	// same: Remote-MTA for an SMTP reply, connection, TLS or DANE error, and
	// Diagnostic-Code only for an SMTP reply.
	var rm interface{ RemoteMTA() string }
	if errors.As(err, &rm) && rm.RemoteMTA() != "" {
		w("Remote-MTA: dns; %s", oneLine(rm.RemoteMTA()))
	}
	if reply {
		w("Diagnostic-Code: smtp; %s", diag)
	}
	w("Last-Attempt-Date: %s", date)
	w("")
	w("--%s", boundary)
	w("Content-Type: text/rfc822-headers")
	w("")
	// The relay's private result field is not part of the mail the owner sent.
	_, orig := authctx.Take(q.Raw)
	b.Write(headersOf(orig))
	w("")
	w("--%s--", boundary)
	return b.Bytes()
}

// statusOf is the RFC 3463 status and a one-line diagnostic for err, and
// whether err is an SMTP reply from the remote server.
func statusOf(err error, failed bool) (string, string, bool) {
	diag := "no answer"
	if err != nil {
		diag = oneLine(redact.Err(err))
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		if f := strings.Fields(te.Msg); len(f) > 0 && dotted(f[0]) && f[0][0] == byte('0'+te.Code/100) {
			return f[0], oneLine(fmt.Sprintf("%d %s", te.Code, redact.Text(te.Msg))), true
		}
		return fmt.Sprintf("%d.0.0", te.Code/100), oneLine(fmt.Sprintf("%d %s", te.Code, redact.Text(te.Msg))), true
	}
	if failed {
		return "5.4.7", diag, false // delivery time expired
	}
	return "4.4.1", diag, false // no answer from host
}

func dotted(s string) bool {
	p := strings.Split(s, ".")
	if len(p) != 3 {
		return false
	}
	for _, x := range p {
		if x == "" || len(x) > 3 || strings.Trim(x, "0123456789") != "" {
			return false
		}
	}
	return true
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 400 {
		s = s[:400]
		// Cut on a character boundary, so no half character is left at
		// the end. Bad bytes earlier on are left as they are.
		for i := 0; i < utf8.UTFMax-1 && len(s) > 0; i++ {
			if r, n := utf8.DecodeLastRuneInString(s); r != utf8.RuneError || n > 1 {
				break
			}
			s = s[:len(s)-1]
		}
	}
	return s
}

// headersOf is the header block of raw, CRLF line ends, without the body.
func headersOf(raw []byte) []byte {
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			break
		}
		out.WriteString(line)
		out.WriteString("\r\n")
	}
	return out.Bytes()
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// utf8AddrXtext writes a in the utf-8-addr-xtext form of RFC 6533 section 3:
// printable ASCII stays as it is, except '\', '+' and '=', and every other
// character, space and controls included, becomes \x{HEXPOINT}, its code
// point in at least two upper-case hex digits.
func utf8AddrXtext(a string) string {
	var b strings.Builder
	for _, r := range a {
		if r > 0x20 && r < 0x7f && r != '\\' && r != '+' && r != '=' {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 {
			// No control code point belongs in an address, and HEXPOINT
			// has no form for some of them (RFC 6533 section 3), so they
			// are written as the replacement character.
			r = utf8.RuneError
		}
		fmt.Fprintf(&b, "\\x{%02X}", r)
	}
	return b.String()
}
