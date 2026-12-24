package main

import (
	"bytes"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"testing"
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
	return m.Header.Get("Subject") + "\n" + string(note.data)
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
