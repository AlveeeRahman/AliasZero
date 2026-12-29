package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

// inviteMail is an ordinary invitation from the customer, the way Google
// Calendar sends one: a text part, the inline text/calendar part with
// method=REQUEST, and invite.ics.
func inviteMail(id string) []byte {
	ics := "BEGIN:VCALENDAR\r\nPRODID:-//Google Inc//Google Calendar 70.9054//EN\r\nVERSION:2.0\r\nCALSCALE:GREGORIAN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n" +
		"DTSTART:20270105T150000Z\r\nDTEND:20270105T153000Z\r\nDTSTAMP:20261229T120000Z\r\nORGANIZER;CN=Jane Doe:mailto:jane@customer.example\r\nUID:inv42@google.com\r\n" +
		"ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=support@example.com;X-NUM-GUESTS=0:mailto:support@example.com\r\n" +
		"ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=TRUE;CN=Jane Doe;X-NUM-GUESTS=0:mailto:jane@customer.example\r\n" +
		"SEQUENCE:0\r\nSTATUS:CONFIRMED\r\nSUMMARY:Setup call\r\nTRANSP:OPAQUE\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:This is an event reminder\r\nTRIGGER:-P0DT0H10M0S\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(ics))
	return []byte(crlf(`From: Jane Doe <jane@customer.example>
To: support@example.com
Subject: Invitation: Setup call
Date: Mon, 30 Nov 2026 07:00:00 +0000
Message-ID: <` + id + `@customer.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=m

--m
Content-Type: multipart/alternative; boundary=a

--a
Content-Type: text/plain; charset=utf-8

You have been invited to Setup call.
--a
Content-Type: text/calendar; charset=UTF-8; method=REQUEST
Content-Transfer-Encoding: base64

` + b64 + `
--a--
--m
Content-Type: application/ics; name="invite.ics"
Content-Disposition: attachment; filename="invite.ics"
Content-Transfer-Encoding: base64

` + b64 + `
--m--
`))
}

// calendars returns every text/calendar part of a mail, decoded.
func calendars(t *testing.T, raw []byte) []string {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(ct, cte string, body []byte)
	walk = func(ct, cte string, body []byte) {
		mt, params, _ := mime.ParseMediaType(ct)
		if strings.HasPrefix(mt, "multipart/") {
			r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			for {
				p, err := r.NextRawPart()
				if err != nil {
					return
				}
				b, _ := io.ReadAll(p)
				walk(p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), b)
			}
		}
		if mt == "text/calendar" || mt == "application/ics" {
			if strings.EqualFold(cte, "base64") {
				body, _ = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
			}
			out = append(out, strings.ReplaceAll(string(body), "\r\n ", ""))
		}
	}
	b, _ := io.ReadAll(m.Body)
	walk(m.Header.Get("Content-Type"), m.Header.Get("Content-Transfer-Encoding"), b)
	return out
}

// FS2 end to end: the forwarded invitation names the conversation's reply
// address as its organizer, so Accept in the owner's mail app answers the
// relay. The relay sends that answer to the customer from the support
// address, with the owner's own address and name taken out of the
// calendar part and the customer named as the organizer again.
func TestR5InvitationAnswerLeavesFromTheSupportAddress(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, inProcess
	f.take(t, inviteMail("inv1"))
	fwd := f.sender.out[len(f.sender.out)-1].raw
	token := replyAddr.FindStringSubmatch(header(t, fwd).Header.Get("Reply-To"))[1]
	cals := calendars(t, fwd)
	if len(cals) != 2 {
		t.Fatalf("%d calendar parts in\n%s", len(cals), fwd)
	}
	for _, c := range cals {
		if !strings.Contains(c, "ORGANIZER;CN=Jane Doe:mailto:reply+"+token+"@example.com\r\n") || !strings.Contains(c, "METHOD:REQUEST") ||
			!strings.Contains(c, "mailto:support@example.com\r\n") || strings.Contains(c, "mailto:jane@customer.example") || !strings.Contains(c, "ACTION:DISPLAY") {
			t.Fatalf("forwarded invitation:\n%s", c)
		}
	}
	if !bytes.Contains(fwd, []byte("method=REQUEST")) || bytes.Contains(fwd, []byte("[AliasZero]")) {
		t.Fatalf("an ordinary invitation lost its method or got a note:\n%s", fwd)
	}

	// The owner presses Accept. Gmail sends an iTIP REPLY from the owner's
	// own mailbox to the organizer, which is now the reply address.
	answer := "BEGIN:VCALENDAR\r\nPRODID:-//Google Inc//Google Calendar 70.9054//EN\r\nVERSION:2.0\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nDTSTART:20270105T150000Z\r\n" +
		"ORGANIZER;CN=Jane Doe:mailto:reply+" + token + "@example.com\r\nUID:inv42@google.com\r\n" +
		"ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;CN=Owner Name;SENT-BY=\"mailto:owner@gmail.example\";X-NUM-GUESTS=0:mailto:owner@gmail.example\r\n" +
		"SEQUENCE:0\r\nSUMMARY:Setup call\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	reply := crlf(`From: Owner Name <owner@gmail.example>
To: reply+` + token + `@example.com
Subject: Accepted: Setup call
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <CAinv1@mail.gmail.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=m

--m
Content-Type: multipart/alternative; boundary=a

--a
Content-Type: text/plain; charset=utf-8

Accepted: Setup call
--a
Content-Type: text/calendar; charset=UTF-8; method=REPLY
Content-Transfer-Encoding: base64

` + base64.StdEncoding.EncodeToString([]byte(answer)) + `
--a--
--m
Content-Type: application/ics; name="invite.ics"
Content-Disposition: attachment; filename="invite.ics"
Content-Transfer-Encoding: base64

` + base64.StdEncoding.EncodeToString([]byte(answer)) + `
--m--
`)
	res, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, reply))
	if err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "jane@customer.example" || s.from != "support@example.com" {
		t.Fatalf("envelope %s -> %s", s.from, s.rcpt)
	}
	for _, leak := range []string{"owner@gmail.example", "gmail.example", "Owner Name"} {
		if bytes.Contains(s.raw, []byte(leak)) {
			t.Fatalf("the answer names %q:\n%s", leak, s.raw)
		}
	}
	cals = calendars(t, s.raw)
	if len(cals) != 2 {
		t.Fatalf("%d calendar parts in\n%s", len(cals), s.raw)
	}
	for _, c := range cals {
		if strings.Contains(c, "gmail") || strings.Contains(c, "reply+") || !strings.Contains(c, "METHOD:REPLY") || !strings.Contains(c, "PARTSTAT=ACCEPTED") ||
			!strings.Contains(c, "ORGANIZER;CN=Jane Doe:mailto:jane@customer.example\r\n") || !strings.Contains(c, ":mailto:support@example.com\r\n") {
			t.Fatalf("answer's calendar part:\n%s", c)
		}
	}
}
