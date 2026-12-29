package shield

import (
	"net/textproto"
	"strings"
	"testing"
)

// startReply is start with the conversation's reply address, as the relay
// sets it for a forward.
var startReply = &Start{Prefix: "reply+", Domain: "example.com", As: "support", Ours: []string{"example.com", "example.org"}, Reply: "reply+tok123@example.com"}

func invite(lines ...string) string {
	return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Google Inc//Google Calendar 70.9054//EN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:abc123@google.com\r\nDTSTART:20270105T150000Z\r\nDTEND:20270105T153000Z\r\nSUMMARY:Billing call\r\n" +
		strings.Join(lines, "\r\n") + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
}

func unfolded(b []byte) string {
	return strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n ", ""), "\r\n\t", "")
}

// FS2: an invitation's ORGANIZER is where the owner's mail app sends Accept
// or Decline (RFC 5546 section 3.2.3), from the owner's own mailbox. It now
// names the conversation's reply address, so the answer goes back through
// the relay as an owner reply. The other addresses a reply could go to get
// the start address, as a mail link does.
func TestR5InvitationAnswersGoThroughTheRelay(t *testing.T) {
	in := invite(
		"ORGANIZER;CN=Billing;SENT-BY=\"mailto:Assistant@Evil.test\":MAILTO:eve@evil.test",
		"ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=support@example.com:mailto:support@example.com",
		"ATTENDEE;PARTSTAT=ACCEPTED;CN=Mallory;DELEGATED-FROM=\"mailto:boss@evil.test\":mailto:mallory@evil.test",
		"X-MS-OLK-SENDER;CN=Eve:mailto:eve%40evil.test",
		"ATTENDEE;CN=Folded:mailto:fo\r\n ld@evil.test",
		"ATTENDEE:mailto:two@evil.test,three@evil.test")
	for _, mt := range []string{"text/calendar; method=REQUEST", "application/octet-stream"} {
		got, r := oneStart2(t, "invite.ics", mt, []byte(in))
		s := unfolded(got)
		for _, bad := range []string{"eve@", "eve%40", "Assistant@", "boss@evil.test", "mallory@evil.test", "fold@", "two@", "three@"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s: %q is still in the invitation:\n%s", mt, bad, s)
			}
		}
		for _, want := range []string{
			"ORGANIZER;CN=Billing;SENT-BY=\"mailto:reply+tok123@example.com\":mailto:reply+tok123@example.com\r\n",
			"CN=support@example.com:mailto:support@example.com\r\n",
			"DELEGATED-FROM=\"mailto:reply+new.boss=evil.test=support@example.com\":mailto:reply+new.mallory=evil.test=support@example.com\r\n",
			"X-MS-OLK-SENDER;CN=Eve:mailto:reply+tok123@example.com\r\n",
			"ATTENDEE;CN=Folded:mailto:reply+new.fold=evil.test=support@example.com\r\n",
			"METHOD:REQUEST", "UID:abc123@google.com", "SUMMARY:Billing call",
		} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %q in\n%s", mt, want, s)
			}
		}
		if r.Lossy() {
			t.Errorf("%s: an ordinary invitation got a note: %+v", mt, r.Notes)
		}
	}
	// The inline invitation keeps its method, so it still shows Accept.
	h, b := attach("invite.ics", "text/calendar; method=REQUEST; charset=utf-8", []byte(in))
	oh, _, _, err := Clean(h, b, Options{Start: startReply})
	if err != nil || !strings.Contains(oh.Get("Content-Type"), "method=REQUEST") {
		t.Fatal(oh, err)
	}
}

// A calendar service sends the invitation as an unnamed part next to the text
// (RFC 6047 section 2.4) and again as an attached invite.ics. Outlook shows
// Accept and Decline only for the unnamed part, so it must not come out as an
// attachment, while the attached copy stays one.
func TestR5InlineInvitationIsNotAnAttachment(t *testing.T) {
	in := strings.ReplaceAll(invite(
		"ORGANIZER;CN=Dana:mailto:dana@customer.example",
		"ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=support@example.com:mailto:support@example.com"), "\r\n", "\n")
	raw := "Content-Type: multipart/mixed; boundary=m\n\n--m\nContent-Type: multipart/alternative; boundary=a\n\n" +
		"--a\nContent-Type: text/plain; charset=utf-8\n\nBilling call\n" +
		"--a\nContent-Type: text/html; charset=utf-8\n\n<p>Billing call</p>\n" +
		"--a\nContent-Type: text/calendar; charset=utf-8; method=REQUEST\nContent-Transfer-Encoding: 7bit\n\n" + in +
		"\n--a--\n--m\nContent-Type: application/ics; name=\"invite.ics\"\nContent-Disposition: attachment; filename=\"invite.ics\"\n\n" + in + "\n--m--\n"
	got, r, err := cleanStart(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "attachment.ics") {
		t.Errorf("the inline invitation got a file name:\n%s", got)
	}
	if n := strings.Count(got, "Content-Disposition: attachment"); n != 1 {
		t.Errorf("%d attachments, want only invite.ics:\n%s", n, got)
	}
	if !strings.Contains(got, "method=REQUEST") || !strings.Contains(got, "invite.ics") {
		t.Errorf("the method or the attached copy is gone:\n%s", got)
	}
	if r.Lossy() {
		t.Errorf("an ordinary invitation got a note: %+v", r.Notes)
	}
	// Only a part that says it is a calendar stays unnamed.
	h := textproto.MIMEHeader{"Content-Type": {"application/octet-stream"}}
	oh, _, _, err := Clean(h, []byte(in), Options{Start: startReply})
	if err != nil || !strings.HasPrefix(oh.Get("Content-Disposition"), "attachment") {
		t.Errorf("an unnamed file is not an attachment: %v %v", oh, err)
	}
}

// Without a reply address the organizer gets the start address too, and
// without Start at all the invitation stays as it came.
func TestR5InvitationWithoutReplyAddress(t *testing.T) {
	in := invite("ORGANIZER;CN=Dana:mailto:dana@customer.example")
	got, _ := oneStart(t, "invite.ics", "text/calendar", []byte(in))
	if !strings.Contains(unfolded(got), "ORGANIZER;CN=Dana:mailto:reply+new.dana=customer.example=support@example.com\r\n") {
		t.Error(string(got))
	}
	_, got, _ = one(t, "invite.ics", "text/calendar", []byte(in))
	if !strings.Contains(string(got), "ORGANIZER;CN=Dana:mailto:dana@customer.example\r\n") {
		t.Error(string(got))
	}
}

// FS12: a reminder that only shows a line of text is harmless and stays.
// One that plays a file, sends mail or runs something goes, with the note.
func TestR5InvitationRemindersAndNote(t *testing.T) {
	in := invite("ORGANIZER:mailto:dana@customer.example", "BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:This is an event reminder", "TRIGGER:-P0DT0H10M0S", "END:VALARM")
	got, r := oneStart2(t, "invite.ics", "text/calendar", []byte(in))
	if s := string(got); !strings.Contains(s, "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:This is an event reminder\r\nTRIGGER:-P0DT0H10M0S\r\nEND:VALARM\r\n") || r.Lossy() {
		t.Errorf("%s %+v", s, r.Notes)
	}
	for _, alarm := range [][]string{
		{"ACTION:AUDIO", "ATTACH;VALUE=URI:http://track.evil.test/a.wav", "TRIGGER:-PT5M"},
		{"ACTION:EMAIL", "ATTENDEE:mailto:eve@evil.test", "SUMMARY:x", "DESCRIPTION:y", "TRIGGER:-PT5M"},
		{"ACTION:DISPLAY", "DESCRIPTION:x", "TRIGGER:-PT5M", "ATTACH:http://track.evil.test/b"},
		{"ACTION:DISPLAY", "DESCRIPTION:x", "TRIGGER:-PT5M", "URL:http://track.evil.test/c"},
		{"ACTION:EMAIL", "ATTENDEE:mailto:eve@evil.test", "BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:-PT5M", "END:VALARM", "TRIGGER:-PT5M"},
	} {
		in := invite(append([]string{"ORGANIZER:mailto:dana@customer.example", "BEGIN:VALARM"}, append(alarm, "END:VALARM")...)...)
		got, r := oneStart2(t, "invite.ics", "text/calendar", []byte(in))
		if s := string(got); strings.Contains(s, "VALARM") || strings.Contains(s, "evil") || !r.Lossy() {
			t.Errorf("%v: %s %+v", alarm, s, r.Notes)
		}
	}
}

// A reminder that never ends takes nothing after it with it.
func TestR5InvitationUnendedReminder(t *testing.T) {
	in := "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:1\r\nBEGIN:VALARM\r\nACTION:AUDIO\r\nATTACH:http://track.evil.test/a\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	got, r := oneStart2(t, "invite.ics", "text/calendar", []byte(in))
	if s := string(got); strings.Contains(s, "evil") || !strings.HasSuffix(s, "END:VEVENT\r\nEND:VCALENDAR\r\n") || !r.Lossy() {
		t.Errorf("%q %+v", s, r.Notes)
	}
}

func oneStart2(t *testing.T, name, mt string, data []byte) ([]byte, *Report) {
	t.Helper()
	h, b := attach(name, mt, data)
	_, ob, r, err := Clean(h, b, Options{Start: startReply})
	if err != nil {
		t.Fatal(err)
	}
	return decode64(ob), r
}
