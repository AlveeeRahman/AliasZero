package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/shield/box"
)

// The answer to an invitation goes to its ORGANIZER (RFC 5546 section
// 3.2.3), so a forward that still names the customer there makes Accept
// leave from the owner's own mailbox. These tests run every shield mode, as
// most servers run with the shield off.

var shieldModes = []ShieldMode{"", ShieldOff, ShieldWatch, ShieldOn}

// inviteShape is one way a mail app sends an invitation.
type inviteShape struct {
	name string
	raw  func(id string) string
	// alarm is a reminder only the shield takes out, "" for none.
	alarm string
}

const inviteHead = `From: Jane Doe <jane@customer.example>
To: support@example.com
Subject: Invitation: Setup call
Date: Mon, 30 Nov 2026 07:00:00 +0000
Message-ID: <ID@customer.example>
MIME-Version: 1.0
`

func ics(lines ...string) string {
	return "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:REQUEST\nBEGIN:VEVENT\nUID:inv42@customer.example\nDTSTAMP:20261229T120000Z\nDTSTART:20270105T150000Z\nDTEND:20270105T153000Z\nSUMMARY:Setup call\n" +
		strings.Join(lines, "\n") + "\nEND:VEVENT\nEND:VCALENDAR\n"
}

func b64crlf(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
}

var inviteShapes = []inviteShape{
	// Google Calendar: the unnamed part and the same again as invite.ics.
	{name: "gmail", raw: func(id string) string {
		c := b64crlf(ics("ORGANIZER;CN=Jane Doe:mailto:jane@customer.example",
			"ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=support@example.com;X-NUM-GUESTS=0:mailto:support@example.com",
			"ATTENDEE;CUTYPE=INDIVIDUAL;PARTSTAT=ACCEPTED;CN=Bob;X-NUM-GUESTS=0:mailto:bob@customer.example"))
		return inviteHead + `Content-Type: multipart/mixed; boundary=m

--m
Content-Type: multipart/alternative; boundary=a

--a
Content-Type: text/plain; charset=utf-8

You have been invited.
--a
Content-Type: text/html; charset="UTF-8"
Content-Transfer-Encoding: quoted-printable

<p>Invited by <a class=3D"x" href=3D"mailto:jane@customer.example">Jane</a></p>
--a
Content-Type: text/calendar; charset="UTF-8"; method=REQUEST
Content-Transfer-Encoding: base64

` + c + `
--a--
--m
Content-Type: application/ics; name="invite.ics"
Content-Disposition: attachment; filename="invite.ics"
Content-Transfer-Encoding: base64

` + c + `
--m--
`
	}},
	// Outlook: one calendar part in the alternative, folded lines, SENT-BY,
	// its own sender line and a reminder.
	{name: "outlook", alarm: "ACTION:DISPLAY", raw: func(id string) string {
		c := b64crlf(ics("ORGANIZER;CN=Jane Doe;SENT-BY=\"mailto:assistant@customer.exam\n ple\":mailto:jane@customer.example",
			"ATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=Support:mailto:sup\n port@example.com",
			"DESCRIPTION;LANGUAGE=en-US:Hello\\n", "X-MS-OLK-SENDER;CN=Jane:mailto:jane@customer.example", "X-MICROSOFT-CDO-BUSYSTATUS:TENTATIVE",
			"BEGIN:VALARM", "DESCRIPTION:REMINDER", "TRIGGER;RELATED=START:-PT15M", "ACTION:DISPLAY", "END:VALARM"))
		return inviteHead + `Content-Type: multipart/alternative; boundary="_000_x_"

--_000_x_
Content-Type: text/plain; charset="us-ascii"

Hello
--_000_x_
Content-Type: text/html; charset="us-ascii"

<html><body><p>Hello</p></body></html>
--_000_x_
Content-Type: text/calendar; charset="utf-8"; method=REQUEST
Content-Transfer-Encoding: base64

` + c + `
--_000_x_--
`
	}},
	// Proton: the invitation is an attached file with its method.
	{name: "proton", raw: func(id string) string {
		c := b64crlf(ics("ORGANIZER;CN=Jane Doe:mailto:jane@customer.example",
			"ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;RSVP=TRUE;PARTSTAT=NEEDS-ACTION;X-PM-TOKEN=abc:mailto:support@example.com"))
		return inviteHead + `Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/plain; charset=utf-8

You are invited to Setup call.
--b1
Content-Type: text/calendar; filename="invite.ics"; name="invite.ics"; method=REQUEST
Content-Disposition: attachment; filename="invite.ics"; name="invite.ics"
Content-Transfer-Encoding: base64

` + c + `
--b1--
`
	}},
	// Apple: the address is in EMAIL= and the value is not a mail address.
	{name: "apple", raw: func(id string) string {
		c := b64crlf(ics(`ORGANIZER;CN="Jane Doe";EMAIL="jane@customer.example":/aMTIzNDU2/principal/`,
			`ATTENDEE;CN="Bob";CUTYPE=INDIVIDUAL;EMAIL=bob@customer.example;PARTSTAT=ACCEPTED:mailto:bob@customer.example`))
		return inviteHead + `Content-Type: multipart/mixed; boundary="Apple-Mail=_1"

--Apple-Mail=_1
Content-Type: text/calendar; charset=utf-8; method=REQUEST
Content-Disposition: attachment; filename=iCal-1.ics
Content-Transfer-Encoding: base64

` + c + `
--Apple-Mail=_1--
`
	}},
	// A calendar that only its name or content gives away.
	{name: "octet-stream", raw: func(id string) string {
		return inviteHead + `Content-Type: application/octet-stream; name="meeting.ics"
Content-Disposition: attachment; filename="meeting.ics"
Content-Transfer-Encoding: base64

` + b64crlf(ics("ORGANIZER:mailto:jane@customer.example")) + `
`
	}},
	// The whole mail is the invitation, sent as plain 8bit text.
	{name: "bare", raw: func(id string) string {
		return inviteHead + `Content-Type: text/calendar; charset=utf-8; method=REQUEST

` + ics("ORGANIZER;CN=Jané:mailto:jane@customer.example")
	}},
	// Forwarded as an attached mail.
	{name: "attached mail", raw: func(id string) string {
		return inviteHead + `Content-Type: multipart/mixed; boundary=o

--o
Content-Type: message/rfc822

From: Jane Doe <jane@customer.example>
Subject: Invitation
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary=i

--i
Content-Type: text/calendar; charset=utf-8; method=REQUEST

` + ics("ORGANIZER:mailto:jane@customer.example") + `
--i--
--o--
`
	}},
	// Signed: the signature can't stay on a changed copy.
	{name: "signed", raw: func(id string) string {
		return inviteHead + `Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary=s

--s
Content-Type: text/calendar; charset=utf-8; method=REQUEST

` + ics("ORGANIZER:mailto:jane@customer.example") + `
--s
Content-Type: application/pkcs7-signature; name=smime.p7s
Content-Transfer-Encoding: base64

MIIBAAYJKoZIhvcNAQcC
--s--
`
	}},
}

func TestR6InvitationAnswersThroughTheRelayInEveryMode(t *testing.T) {
	for _, mode := range shieldModes {
		for _, s := range inviteShapes {
			t.Run(string(mode)+"/"+s.name, func(t *testing.T) {
				f := newFixture(t)
				f.relay.cfg.Shield, f.relay.cfg.Clean = mode, inProcess
				f.take(t, []byte(crlf(strings.Replace(s.raw(""), "<ID@", "<inv@", 1))))
				fwd := f.sender.out[len(f.sender.out)-1].raw
				token := replyAddr.FindStringSubmatch(header(t, fwd).Header.Get("Reply-To"))[1]
				all := text(t, fwd)
				cals := regexp.MustCompile(`(?s)BEGIN:VCALENDAR.*?END:VCALENDAR`).FindAllString(all, -1)
				if len(cals) == 0 {
					t.Fatalf("the invitation is gone:\n%s", fwd)
				}
				for _, c := range cals {
					for _, l := range strings.Split(c, "\n") {
						if strings.HasPrefix(l, "ORGANIZER") && !strings.Contains(l, "reply+"+token+"@example.com") {
							t.Errorf("Accept would not go to the conversation: %s", l)
						}
						if !strings.Contains(l, "CN=") || strings.Contains(l, "mailto") {
							if strings.Contains(l, "mailto:jane@") || strings.Contains(l, "mailto:bob@") || strings.Contains(l, "mailto:assistant@") || regexp.MustCompile(`EMAIL="?(jane|bob)@`).MatchString(l) {
								t.Errorf("still names a customer address: %s", l)
							}
						}
					}
					if !strings.Contains(c, "METHOD:REQUEST") || !strings.Contains(c, "UID:inv42@customer.example") || !strings.Contains(c, s.alarm) {
						t.Errorf("the invitation lost a line:\n%s", c)
					}
				}
				if s.name == "gmail" && !strings.Contains(all, "mailto:reply+new.bob=customer.example=support@example.com") {
					t.Errorf("the other guest has no start address:\n%s", all)
				}
				if s.name == "gmail" && !strings.Contains(all, `href="mailto:reply+new.jane=customer.example=support@example.com"`) {
					t.Errorf("a mail link in the text would write from the owner's own address:\n%s", all)
				}
				if strings.Contains(all, "mailto:jane@customer.example") {
					t.Errorf("mail link left:\n%s", all)
				}
			})
		}
	}
}

// Off and watch change the addresses and nothing else.
func TestR6OffAndWatchChangeOnlyTheAddresses(t *testing.T) {
	undo := regexp.MustCompile(`reply\+new\.([a-z]+)=customer\.example=support@example\.com|reply\+[a-z2-7]{20}@example\.com`)
	for _, mode := range []ShieldMode{ShieldOff, ShieldWatch} {
		for _, s := range inviteShapes {
			if s.name == "signed" {
				continue // its signature goes, see below
			}
			f := newFixture(t)
			f.relay.cfg.Shield, f.relay.cfg.Clean = mode, inProcess
			in := []byte(crlf(strings.Replace(s.raw(""), "<ID@", "<inv@", 1)))
			f.take(t, in)
			back := func(raw []byte) string {
				return undo.ReplaceAllStringFunc(body(t, raw), func(a string) string {
					if m := undo.FindStringSubmatch(a); m[1] != "" {
						return m[1] + "@customer.example"
					}
					return "jane@customer.example"
				})
			}
			want := strings.ReplaceAll(back(in), "assistant@customer.example", "jane@customer.example")
			if got := back(f.sender.out[0].raw); got != want {
				t.Errorf("%s/%s: more than the addresses changed\n--- got\n%s\n--- want\n%s", mode, s.name, got, want)
			}
		}
		// Mail without a mail link or an invitation is the same byte for byte.
		f := newFixture(t)
		f.relay.cfg.Shield, f.relay.cfg.Clean = mode, inProcess
		in := withFile("s9", "<script>x</script><a href='https://a.example/?q=mailto:x@y.example'>Hello</a> <a href=mailto:support@example.com>us</a>", "run.bat", "echo")
		f.take(t, in)
		_, want, _ := bytes.Cut(in, []byte("\r\n\r\n"))
		_, got, _ := bytes.Cut(f.sender.out[0].raw, []byte("\r\n\r\n"))
		if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
			t.Errorf("%s: ordinary mail changed\n%s", mode, got)
		}
	}
}

func TestR6WatchHeaderSaysWhenAnAddressChanged(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldWatch, inProcess
	f.take(t, inviteMail("w1"))
	if h := header(t, f.sender.out[0].raw).Header.Get(shieldHeader); strings.Contains(h, "nothing was changed") || !strings.Contains(h, "only addresses were changed") {
		t.Errorf("header %q", h)
	}
	f.take(t, withFile("w2", "Hello", "a.txt", "x"))
	if h := header(t, []byte(f.last())).Header.Get(shieldHeader); !strings.Contains(h, "watching, nothing was changed") {
		t.Errorf("header %q", h)
	}
	// Off adds no header.
	f = newFixture(t)
	f.take(t, inviteMail("w3"))
	if h := header(t, f.sender.out[0].raw).Header.Get(shieldHeader); h != "" {
		t.Errorf("header %q", h)
	}
}

// The step does not need the cleaner, and an original the owner asked for
// gets it too.
func TestR6InvitationWhenTheCleanerIsDownAndInAnOriginal(t *testing.T) {
	for _, mode := range []ShieldMode{ShieldWatch, ShieldOn} {
		f := newFixture(t)
		f.relay.cfg.Shield, f.relay.cfg.Clean = mode, failing(1, box.ErrNotStarted)
		f.take(t, inviteMail("d1"))
		if strings.Contains(text(t, f.sender.out[0].raw), "mailto:jane@customer.example") {
			t.Errorf("%s: the cleaner is down and Accept would answer the customer directly", mode)
		}
	}
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, inProcess
	raw := strings.Replace(string(inviteMail("d2")), "--m--", "--m\r\nContent-Type: application/octet-stream; name=run.bat\r\nContent-Disposition: attachment; filename=run.bat\r\n\r\necho\r\n--m--", 1)
	f.take(t, []byte(raw))
	ctx := context.Background()
	l, _ := f.relay.store.ListQuarantine(ctx)
	if len(l) != 1 {
		t.Fatal("no original kept")
	}
	_, _ = f.relay.store.ReleaseQuarantine(ctx, l[0].ID)
	if n, err := f.relay.ForwardReleased(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if got := text(t, []byte(f.last())); !strings.Contains(got, "run.bat") && !strings.Contains(f.last(), "run.bat") || strings.Contains(got, "mailto:jane@customer.example") {
		t.Errorf("released original:\n%s", got)
	}
}

// The way back: Proton, Outlook and Gmail answer the organizer they saw, and
// the customer's calendar gets its own organizer again, with every leak
// policy. A guest's start address in the answer is that guest again.
func TestR6InvitationAnswerInEveryModeAndLeakPolicy(t *testing.T) {
	for _, mode := range shieldModes {
		for _, policy := range []LeakPolicy{"", LeakOff} {
			for name, inline := range map[string]bool{"gmail": true, "outlook": true, "proton": false} {
				f := newFixture(t)
				f.relay.cfg.Shield, f.relay.cfg.Clean, f.relay.cfg.LeakPolicy = mode, inProcess, policy
				f.take(t, inviteMail("b1"))
				token := replyAddr.FindStringSubmatch(header(t, f.sender.out[0].raw).Header.Get("Reply-To"))[1]
				answer := strings.Replace(ics("ORGANIZER;CN=Jane Doe;EMAIL=\"reply+"+token+"@example.com\":mailto:reply+"+token+"@example.com", "ATTENDEE;PARTSTAT=ACCEPTED:mailto:owner@gmail.example",
					"ATTENDEE;PARTSTAT=ACCEPTED:mailto:reply+new.bob=customer.example=support@example.com"), "METHOD:REQUEST", "METHOD:REPLY", 1)
				disp := `Content-Disposition: attachment; filename="invite.ics"` + "\n"
				if inline {
					disp = ""
				}
				raw := crlf(`From: Owner Name <owner@gmail.example>
To: reply+` + token + `@example.com
Subject: Accepted: Setup call
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <b1@mail.gmail.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=m

--m
Content-Type: text/plain; charset=utf-8

Accepted
--m
Content-Type: text/calendar; charset=UTF-8; method=REPLY
` + disp + `Content-Transfer-Encoding: base64

` + b64crlf(answer) + `
--m--
`)
				if res, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, raw)); err != nil || res != Replied {
					t.Fatalf("%s/%s/%s: %v %v", mode, policy, name, res, err)
				}
				got := text(t, []byte(f.last()))
				if !strings.Contains(got, "ORGANIZER;CN=Jane Doe;EMAIL=\"jane@customer.example\":mailto:jane@customer.example") || strings.Contains(got, "reply+") || !strings.Contains(got, "mailto:bob@customer.example") {
					t.Errorf("%s/%s/%s: the customer's calendar gets\n%s", mode, policy, name, got)
				}
				if policy != LeakOff && strings.Contains(f.last(), "gmail.example") {
					t.Errorf("%s/%s: the answer names the owner\n%s", mode, name, f.last())
				}
			}
		}
	}
}

// The owner's reply quotes the forward. Start addresses in the quote become
// the addresses the customer wrote.
func TestR6QuotedStartAddressesGoBack(t *testing.T) {
	for _, policy := range []LeakPolicy{"", LeakBlock, LeakOff} {
		f := newFixture(t)
		f.relay.cfg.LeakPolicy = policy
		f.take(t, withFile("q1", `<p>Write <a href="mailto:Bob@Customer.example?subject=Hi">Bob</a></p>`, "a.txt", "x"))
		fwd := f.last()
		if !strings.Contains(text(t, []byte(fwd)), "mailto:reply+new.bob=customer.example=support@example.com?subject=Hi") {
			t.Fatal(fwd)
		}
		token := replyAddr.FindStringSubmatch(header(t, []byte(fwd)).Header.Get("Reply-To"))[1]
		raw := crlf(`From: Owner Name <owner@gmail.example>
To: reply+` + token + `@example.com
Subject: Re: Question
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <q1@mail.gmail.example>
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>Yes</p><blockquote>Write <a href="mailto:reply%2Bnew.bob%3Dcustomer.example%3Dsupport@example.com?subject=Hi">Bob</a>, reply+new.bob=customer.example=support@example.com</blockquote>
`)
		if res, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, raw)); err != nil || res != Replied {
			t.Fatalf("%s: %v %v", policy, res, err)
		}
		if got := text(t, []byte(f.last())); strings.Contains(got, "new.bob") || strings.Count(got, "bob@customer.example") != 2 {
			t.Errorf("%s:\n%s", policy, got)
		}
	}
}

// text is a mail's parts decoded, with folded calendar lines joined.
func text(t *testing.T, raw []byte) string {
	t.Helper()
	return strings.ReplaceAll(strings.ReplaceAll(body(t, raw), "\r\n ", ""), "\r\n", "\n")
}

// body is a mail's content with every transfer encoding taken off and every
// boundary named by its depth.
func body(t *testing.T, raw []byte) string {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(m.Body)
	var out strings.Builder
	var walk func(ct, disp, cte string, b []byte)
	walk = func(ct, disp, cte string, b []byte) {
		mt, params, _ := mime.ParseMediaType(ct)
		delete(params, "boundary")
		out.WriteString("[" + mime.FormatMediaType(mt, params) + " " + disp + "]\n")
		_, p, _ := mime.ParseMediaType(ct)
		switch {
		case strings.HasPrefix(mt, "multipart/"):
			r := multipart.NewReader(bytes.NewReader(b), p["boundary"])
			for {
				k, err := r.NextRawPart()
				if err != nil {
					return
				}
				kb, _ := io.ReadAll(k)
				walk(k.Header.Get("Content-Type"), k.Header.Get("Content-Disposition"), k.Header.Get("Content-Transfer-Encoding"), kb)
			}
		case mt == "message/rfc822":
			in, err := mail.ReadMessage(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			ib, _ := io.ReadAll(in.Body)
			walk(in.Header.Get("Content-Type"), "", in.Header.Get("Content-Transfer-Encoding"), ib)
			return
		}
		switch strings.ToLower(cte) {
		case "base64":
			b, _ = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), ""))
		case "quoted-printable":
			b, _ = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b)))
		}
		out.WriteString(strings.ReplaceAll(strings.TrimRight(string(b), "\r\n"), "\r\n ", "") + "\n")
	}
	walk(m.Header.Get("Content-Type"), m.Header.Get("Content-Disposition"), m.Header.Get("Content-Transfer-Encoding"), b)
	return out.String()
}
