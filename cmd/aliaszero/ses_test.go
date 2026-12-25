package main

import (
	"bytes"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/outqueue"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// sesHost is an Amazon SES SMTP endpoint, as the SES console shows it.
const sesTestHost = "email-smtp.us-east-2.amazonaws.com"

// sesBounce is the notice SES mails for a bounce, in the layout of the
// samples in sisimai's set-of-emails (lhost-amazonses-*). SES gives each mail
// a Message-ID of its own, so the returned headers never quote the relay's.
func sesBounce(to, rcpt, status string, n int) []byte {
	return []byte(strings.ReplaceAll(fmt.Sprintf(`From: MAILER-DAEMON@us-east-2.amazonses.com
To: %s
Subject: Delivery Status Notification (Failure)
Date: %s
Message-ID: <010f000000000000-dsn%d-000000@us-east-2.amazonses.com>
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="ses1"

--ses1
Content-Type: text/plain; charset=utf-8
Content-Description: Notification

An error occurred while trying to deliver the mail to the following recipients:
%s
--ses1
Content-Type: message/delivery-status
Content-Description: Delivery Status Notification

Reporting-MTA: dsn; e226-1.smtp-out.us-east-2.amazonses.com

Action: failed
Final-Recipient: rfc822; %s
Diagnostic-Code: smtp; 550 5.1.1 user unknown
Status: %s

--ses1
Content-Type: message/rfc822
Content-Description: Undelivered Message

Message-ID: <010f000000000000-mail%d-000000@us-east-2.amazonses.com>
From: Example Support <support@example.com>
To: %s
Subject: Re: Question 1

Yes, it runs on ESP32-S3.

--ses1--
`, to, mailDate(0), n, rcpt, rcpt, status, n, rcpt), "\n", "\r\n"))
}

// lastNote returns what the sink took after the first n messages, which must
// be one note to the owner.
func (e *e2e) lastNote(t *testing.T, n int) string {
	t.Helper()
	got := e.sink.got()
	if len(got) != n+1 {
		t.Fatalf("the relay sent %d messages, want one note to the owner", len(got)-n)
	}
	note := got[n]
	if len(note.rcpt) != 1 || note.rcpt[0] != "owner@gmail.example" {
		t.Fatalf("note went to %v", note.rcpt)
	}
	if note.from == "" {
		t.Fatal("the note has an empty envelope sender, which Amazon SES refuses")
	}
	m, err := mail.ReadMessage(bytes.NewReader(note.data))
	if err != nil {
		t.Fatal(err)
	}
	// Quoted-printable breaks long lines, which would hide a text from the test.
	return m.Header.Get("Subject") + "\n" + strings.ReplaceAll(string(note.data), "=\r\n", "")
}

// A reply sent through Amazon SES bounces. SES mails the notice to the
// envelope sender, with an empty envelope sender of its own, and the owner
// has to hear of it although nothing in it names the relay's Message-ID.
func TestEndToEndAnAmazonSESBounceReachesTheOwner(t *testing.T) {
	e := startE2E(t, map[string]string{"ALIASZERO_SMTP_HOST": sesTestHost, "ALIASZERO_SMTP_PORT": "465"})
	token := e.converse(t, 1)
	got := e.sink.got()
	reply := got[len(got)-1]
	e.mustTake(t, "SES bounce notice", "", reply.from, sesBounce(reply.from, "jane1@customer.example", "5.1.1", 1))
	note := e.lastNote(t, len(got))
	for _, want := range []string{"Your mail was not delivered", "jane1@customer.example", "550 5.1.1 user unknown"} {
		if !strings.Contains(note, want) {
			t.Fatalf("note lacks %q:\n%s", want, note)
		}
	}
	if regexp.MustCompile(`reply\+` + token).MatchString(reply.from) {
		t.Fatal("the envelope sender shows the reply token")
	}
}

// The usual way to write first is a Subject start: the owner writes to the
// support address and puts the person's address in front of the Subject. Sent
// through Amazon SES, it leaves for that person from the support address, a
// later bounce tells the owner who it was for, and an answer comes back.
func TestEndToEndASubjectStartThroughAmazonSES(t *testing.T) {
	e := startE2E(t, map[string]string{"ALIASZERO_SMTP_HOST": sesTestHost, "ALIASZERO_SMTP_PORT": "465"})
	start := e.sign(t, strings.ReplaceAll(`From: Owner <owner@gmail.example>
To: support@example.com
Subject: jane7@customer.example: Your listing is live
Date: `+mailDate(0)+`
Message-ID: <start7@gmail.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello Jane, your listing is live.
`, "\n", "\r\n"))
	e.mustTake(t, "Subject start", "owner@gmail.example", "support@example.com", start)
	got := e.sink.got()
	if len(got) != 1 {
		t.Fatalf("%d mails left, want the start alone", len(got))
	}
	out := got[0]
	m, err := mail.ReadMessage(bytes.NewReader(out.data))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.rcpt) != 1 || out.rcpt[0] != "jane7@customer.example" || m.Header.Get("Subject") != "Your listing is live" ||
		!strings.Contains(m.Header.Get("From"), "support@example.com") || bytes.Contains(out.data, []byte("owner@gmail.example")) {
		t.Fatalf("to %v:\n%s", out.rcpt, out.data)
	}
	if !strings.HasPrefix(out.from, "reply+b.") || bytes.Contains(out.data, []byte("reply+b.")) {
		t.Fatalf("envelope sender %q, want a bounce address that the mail itself does not show", out.from)
	}

	e.mustTake(t, "SES bounce notice", "", out.from, sesBounce(out.from, "jane7@customer.example", "5.1.1", 7))
	note := e.lastNote(t, 1)
	if !strings.Contains(note, "could not deliver your mail to jane7@customer.example") {
		t.Fatalf("the note does not say who the mail was for:\n%s", note)
	}

	e.mustTake(t, "answer", "jane7@customer.example", "support@example.com", customerMailN(7))
	got = e.sink.got()
	if last := got[len(got)-1]; len(got) != 3 || last.rcpt[0] != "owner@gmail.example" || !e2eReplyAddr.Match(last.data) {
		t.Fatalf("the answer did not reach the owner with a reply address, %d mails", len(got))
	}
}

// SES refuses the message itself with a 554 when the account is paused or
// the domain is not verified. A customer's mail must wait then, not bounce.
func TestEndToEndAnSESAccountProblemBouncesNoCustomer(t *testing.T) {
	e := startE2E(t, map[string]string{"ALIASZERO_SMTP_HOST": sesTestHost, "ALIASZERO_SMTP_PORT": "465"})
	for _, answer := range []string{
		"554 Message rejected: Sending paused for this account. For more information, please check the inbox of the email address associated with your AWS account.",
		"554 Message rejected: Email address is not verified. The following identities failed the check in region US-EAST-2: support@example.com",
		"554 Message rejected: Account is paused",
		"554 Message rejected: Mail FROM domain is not verified",
		"554 Configuration set does not exist",
		"554 Message rejected: Configuration set <example-set> does not exist.",
		"554 Access denied: User `arn:aws:iam::000000000000:user/x' is not authorized to perform `ses:SendRawEmail'",
		"454 Throttling failure: Daily message quota exceeded",
	} {
		e.sink.refuseWith(answer)
		if code, body := e.post(t, "jane1@customer.example", "support@example.com", customerMailN(1)); code < 500 {
			t.Errorf("%q: /inbound answered %d %s, which bounces the customer's mail", answer, code, body)
		}
	}
	// Any other 554 is about the message, and the sender has to hear of it.
	e.sink.refuseWith("554 Transaction failed: Illegal filename 'setup.exe'.")
	if code, body := e.post(t, "jane2@customer.example", "support@example.com", customerMailN(2)); code != 422 || !strings.Contains(body, "file type of an attachment") {
		t.Errorf("a refusal of the message itself: %d %s, want 422 with the reason", code, body)
	}
	e.sink.refuseWith("")
	e.mustTake(t, "the first mail again", "jane1@customer.example", "support@example.com", customerMailN(1))
}

// SES can refuse the note about a bounce for a moment. The report is then
// taken on the next try and the owner gets one note.
func TestEndToEndABounceNoteRefusedForNowIsSentLater(t *testing.T) {
	e := startE2E(t, map[string]string{"ALIASZERO_SMTP_HOST": sesTestHost, "ALIASZERO_SMTP_PORT": "465"})
	e.converse(t, 1)
	got := e.sink.got()
	bounce := got[len(got)-1].from
	report := sesBounce(bounce, "jane1@customer.example", "5.1.1", 1)
	e.sink.refuseWith("454 Throttling failure: Maximum sending rate exceeded")
	if code, _ := e.post(t, "", bounce, report); code < 500 {
		t.Fatalf("/inbound answered %d, so the report is gone and the owner never hears of it", code)
	}
	e.sink.refuseWith("")
	e.mustTake(t, "report again", "", bounce, report)
	e.lastNote(t, len(got))
	e.mustTake(t, "report a third time", "", bounce, report)
	e.lastNote(t, len(got))
}

// Only an SES relay gets the bounce address of a relay service: other
// relays keep the support address, and own delivery has its own rules.
func TestServiceBouncesAreForAnSESRelayOnly(t *testing.T) {
	for host, want := range map[string]bool{sesTestHost: true, "smtp.resend.com": false} {
		if got := serviceBounces(config.Config{SMTPHost: host}, smtpout.Relay{}); got != want {
			t.Errorf("relay %s: %v, want %v", host, got, want)
		}
		if serviceBounces(config.Config{SMTPHost: host}, &outqueue.Queue{}) {
			t.Errorf("own delivery with %s set as a relay too: on", host)
		}
	}
}

func TestSESHostKnowsTheSMTPEndpointsOnly(t *testing.T) {
	for host, want := range map[string]bool{
		"email-smtp.us-east-1.amazonaws.com":                       true,
		"Email-SMTP.eu-west-1.amazonaws.com.":                      true,
		"email-smtp-fips.us-gov-west-1.amazonaws.com":              true,
		"email-smtp.ap-south-1.api.aws":                            true,
		"vpce-0a1b-2c3d.email-smtp.us-east-1.vpce.amazonaws.com":   true,
		"abc123.example.mail-manager-smtp.us-east-1.amazonaws.com": false,
		"email-smtp.us-east-1.amazonaws.com.attacker.example":      false,
		"email-smtp.example.com":                                   false,
		"notemail-smtp.us-east-1.amazonaws.com":                    false,
		"smtp.resend.com":                                          false,
		"":                                                         false,
	} {
		if got := sesHost(host); got != want {
			t.Errorf("sesHost(%q) = %v, want %v", host, got, want)
		}
	}
}
