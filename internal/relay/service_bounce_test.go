package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// The tests here are for Config.ServiceBounces: a relay service such as
// Amazon SES, which gives each mail a Message-ID of its own and mails the
// delivery report to the envelope sender it was handed.

// serviceID is the kind of Message-ID such a service writes over the relay's.
const serviceID = "<010f000000000000-mail1-000000@us-east-2.amazonses.com>"

func serviceFixture(t *testing.T, cc bool) *fixture {
	t.Helper()
	f := ccFixture(t, cc)
	f.relay.cfg.ServiceBounces = true
	return f
}

// A report that quotes only the service's own Message-ID reaches the owner.
// The note leaves from the support address, since such a service refuses an
// empty envelope sender, and a second report a day later stops the address,
// as with own delivery.
func TestAServiceBounceIsMatchedByItsAddress(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	out := f.ownerTo(t, f.forward(t))
	if len(out) != 1 || !strings.HasPrefix(out[0].from, "reply+b.") {
		t.Fatalf("reply left as %v", out)
	}
	before := len(f.sender.out)
	if _, err := f.relay.Handle(ctx, "", out[0].from, dsnWith("a", "jane@customer.example", "", serviceID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before+1 {
		t.Fatalf("%d notes sent, want 1", len(f.sender.out)-before)
	}
	note := f.sender.out[before]
	if note.from != "support@example.com" || note.rcpt != "owner@gmail.example" {
		t.Fatalf("note %q -> %q", note.from, note.rcpt)
	}
	if f.stopped(t, "jane@customer.example") {
		t.Fatal("one report stopped the address")
	}
	f.at(25 * time.Hour)
	if _, err := f.relay.Handle(ctx, "", out[0].from, dsnWith("b", "jane@customer.example", "", serviceID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if !f.stopped(t, "jane@customer.example") {
		t.Fatal("a second report a day later did not stop the address")
	}
}

// The note itself can bounce. That report comes to the support address and
// is dropped, so a bounce about a bounce never makes another mail.
func TestABounceOfTheNoteAboutAServiceBounceIsDropped(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	out := f.ownerTo(t, f.forward(t))
	if _, err := f.relay.Handle(ctx, "", out[0].from, dsnWith("a", "jane@customer.example", "", serviceID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	before := len(f.sender.out)
	for _, to := range []string{"support@example.com", out[0].from} {
		res, err := f.relay.Handle(ctx, "", to, dsnWith("n"+to[:7], "owner@gmail.example", "", serviceID, "failed", "5.1.1"))
		if err != nil || res != Dropped {
			t.Fatalf("report about the note at %s: %v %v", to, res, err)
		}
	}
	if n := len(f.sender.out) - before; n != 0 {
		t.Fatalf("a bounce about a bounce sent %d mails", n)
	}
}

// countingSender counts transactions, one per SendTo, as smtpout has it.
type countingSender struct {
	*fakeSender
	calls int
}

func (c *countingSender) SendTo(ctx context.Context, from string, rcpts []string, raw []byte) (map[string]error, error) {
	c.calls++
	for _, r := range rcpts {
		_ = c.Send(ctx, from, r, raw)
	}
	return nil, nil
}

// A reply to several people stays one transaction, so the service's rate
// limit can't refuse the later copies. Its bounce address names the
// conversation and nobody in it: reports are passed on and stop no one.
func TestAServiceReplyToSeveralIsOneTransaction(t *testing.T) {
	f := serviceFixture(t, true)
	ctx := context.Background()
	one := &countingSender{fakeSender: f.sender}
	f.relay.send = one
	token := f.forwardRaw(t, dmarcPass+groupMail)
	out := f.ownerTo(t, token)
	if one.calls != 1 || rcpts(out) != "jane@customer.example bob@customer.example carol@partner.example" {
		t.Fatalf("%d transactions to %s", one.calls, rcpts(out))
	}
	local, _, _ := strings.Cut(out[0].from, "@")
	if !strings.HasPrefix(local, "reply+b.") || strings.Count(local, ".") != 1 {
		t.Fatalf("envelope sender %q, want the bounce address without a recipient tag", out[0].from)
	}
	for i, d := range []time.Duration{0, 25 * time.Hour} {
		f.at(d)
		before := len(f.sender.out)
		if _, err := f.relay.Handle(ctx, "", out[0].from, dsnWith(string(rune('a'+i)), "bob@customer.example", "", serviceID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
		if len(f.sender.out) != before+1 || !strings.Contains(noteText(t, f.sender.out[before].raw), "bob@customer.example") {
			t.Fatal("report not passed on to the owner")
		}
	}
	if f.stopped(t, "bob@customer.example") {
		t.Fatal("a report without a recipient tag stopped an address")
	}
}

// A service also mails complaints (RFC 5965) and automatic answers to the
// envelope sender. With a sender of its own such mail reaches the owner as it
// does at the support address.
func TestOtherMailToAServiceBounceAddressIsHandledAsSupportMail(t *testing.T) {
	complaint := crlf(`From: complaints@email-abuse.amazonses.com
To: x@example.com
Subject: Complaint about your mail
Date: Mon, 30 Nov 2026 10:00:00 +0000
Message-ID: <arf1@email.amazonses.com>
MIME-Version: 1.0
Content-Type: multipart/report; report-type=feedback-report; boundary="r1"

--r1
Content-Type: text/plain

This is an email abuse report.
--r1
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: Example/1.0
Version: 1

--r1
Content-Type: text/rfc822-headers

From: support@example.com
Message-ID: ` + serviceID + `

--r1--
`)
	away := crlf(`From: Jane Doe <jane@customer.example>
To: support@example.com
Subject: Out of office
Date: Mon, 30 Nov 2026 10:00:00 +0000
Message-ID: <away1@customer.example>
Auto-Submitted: auto-replied

I am away until Monday.
`)
	for _, tc := range []struct {
		name, envFrom, raw string
		want               Result
	}{
		{"complaint", "no-reply@amazonses.com", complaint, Forwarded},
		{"automatic answer", "jane@customer.example", away, Forwarded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := serviceFixture(t, false)
			out := f.ownerTo(t, f.forward(t))
			before := len(f.sender.out)
			res, err := f.relay.Handle(context.Background(), tc.envFrom, out[0].from, []byte(tc.raw))
			if err != nil || res != tc.want {
				t.Fatalf("%v %v, want %v", res, err, tc.want)
			}
			// The same mail at the support address of a fresh relay.
			g := serviceFixture(t, false)
			g.ownerTo(t, g.forward(t))
			if same, err := g.relay.Handle(context.Background(), tc.envFrom, "support@example.com", []byte(tc.raw)); err != nil || same != res {
				t.Fatalf("at the support address: %v %v, at the bounce address: %v", same, err, res)
			}
			if got := len(f.sender.out) - before; got != len(g.sender.out)-before {
				t.Fatalf("%d mails sent, %d at the support address", got, len(g.sender.out)-before)
			}
		})
	}
	// With own delivery the customer sees the bounce address, so nothing
	// but a report gets through it.
	f := newFixture(t)
	f.relay.cfg.BounceAddress = true
	out := f.ownerTo(t, f.forward(t))
	if res, err := f.relay.Handle(context.Background(), "jane@customer.example", out[0].from, []byte(away)); err != nil || res != Dropped {
		t.Fatalf("own delivery: %v %v", res, err)
	}
}

// A mail service writes a domain in its ASCII form, whatever form the
// customer's mail used (RFC 5890).
func TestAReportOnAnInternationalDomainIsMatched(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	token := f.forwardRaw(t, strings.ReplaceAll(customerMail, "jane@customer.example", "jane@bücher.example"))
	out := f.ownerTo(t, token)
	if out[0].rcpt != "jane@bücher.example" {
		t.Fatalf("the relay keeps the address as %q", out[0].rcpt)
	}
	before := len(f.sender.out)
	for i, d := range []time.Duration{0, 25 * time.Hour} {
		f.at(d)
		if _, err := f.relay.Handle(ctx, "", out[0].from, dsnWith(string(rune('a'+i)), "jane@xn--bcher-kva.example", "", serviceID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(f.sender.out) - before; n != 2 {
		t.Fatalf("%d notes sent, want 2", n)
	}
	if !f.stopped(t, "jane@bücher.example") {
		t.Fatal("repeated reports did not stop the address")
	}
}

// A bounce address whose support address was removed answers nothing but
// reports.
func TestOtherMailForARemovedSupportAddressIsDropped(t *testing.T) {
	f := serviceFixture(t, false)
	out := f.ownerTo(t, f.forward(t))
	other, _ := mail.ParseAddress("sales@example.com")
	f.relay.cfg.Aliases = []*mail.Address{other}
	before := len(f.sender.out)
	res, err := f.relay.Handle(context.Background(), envFrom, out[0].from, []byte(crlf(strings.Replace(customerMail, "<c1@", "<c2@", 1))))
	if err != nil || res != Dropped || len(f.sender.out) != before {
		t.Fatalf("%v %v, %d mails", res, err, len(f.sender.out)-before)
	}
}

// Mail a mail system wrote to the bounce address reaches the owner in a note
// that names the person the mail was for, also when it is no report the relay
// can read. It stops no one, and none is about an owner's own mailbox.
func TestWhatAMailSystemSendsToAServiceBounceAddressReachesTheOwner(t *testing.T) {
	noType := strings.Replace(string(dsnWith("a", "jane@customer.example", "", serviceID, "failed", "5.1.1")), " report-type=delivery-status;", "", 1)
	plain := crlf(`From: MAILER-DAEMON@mx.customer.example
To: x@example.com
Subject: failure notice
Date: Mon, 30 Nov 2026 10:00:00 +0000
Message-ID: <q1@mx.customer.example>

Hi. This is the mail program. Your message could not be delivered.
`)
	away := strings.NewReplacer("failure notice", "Out of office", "MAILER-DAEMON@mx.customer.example", "MAILER-DAEMON@us-east-2.amazonses.com").Replace(plain)
	const jane = "jane@customer.example"
	for _, tc := range []struct {
		name, envFrom, raw, title string
		notes                     int
	}{
		{"plain text bounce", "", plain, "News about your mail", 1},
		{"automatic answer with a sender", "MAILER-DAEMON@us-east-2.amazonses.com", away, "News about your mail", 1},
		{"report on the address it was sent on to", "", string(dsnWith("a", "j.doe@elsewhere.example", "", serviceID, "failed", "5.1.1")), "News about your mail", 1},
		{"report without a report-type", "", noType, "was not delivered", 1},
		{"report with a sender", "bounce@mx.customer.example", string(dsnWith("a", jane, "", serviceID, "failed", "5.1.1")), "was not delivered", 1},
		{"report about the owner's mailbox", "", string(dsnWith("a", "owner@gmail.example", "", serviceID, "failed", "5.1.1")), "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := serviceFixture(t, false)
			out := f.ownerTo(t, f.forward(t))
			before := len(f.sender.out)
			if res, err := f.relay.Handle(context.Background(), tc.envFrom, out[0].from, []byte(tc.raw)); err != nil || res != Dropped {
				t.Fatalf("%v %v", res, err)
			}
			if n := len(f.sender.out) - before; n != tc.notes {
				t.Fatalf("%d notes, want %d", n, tc.notes)
			}
			if tc.notes == 0 {
				return
			}
			note := f.sender.out[before]
			if note.rcpt != "owner@gmail.example" || !strings.Contains(header(t, note.raw).Header.Get("Subject"), tc.title) || !strings.Contains(noteText(t, note.raw), "your mail to "+jane) {
				t.Fatalf("to %s:\n%s", note.rcpt, note.raw)
			}
		})
	}
	// A report with a sender of its own never counts against the address.
	f := serviceFixture(t, false)
	out := f.ownerTo(t, f.forward(t))
	for i, d := range []time.Duration{0, 25 * time.Hour} {
		f.at(d)
		if _, err := f.relay.Handle(context.Background(), "bounce@mx.customer.example", out[0].from, dsnWith(string(rune('a'+i)), jane, "", serviceID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
	}
	if f.stopped(t, jane) {
		t.Fatal("reports with an ordinary sender stopped the address")
	}
}

// Both ways to write first leave with the person's own bounce address: a
// Subject start at once, and one held for the owner's confirm once it goes
// out. A report on either names the person.
func TestASubjectStartGetsAServiceBounceAddress(t *testing.T) {
	_, f := newInboxFixture(t, true)
	f.relay.cfg.ServiceBounces = true
	raw := signNoTime(t, f, subjectStartMail(founderOwner, "founder@example.com", "dan@dan.example: Your listing is live", "s1@outlook.com"), outlookKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", raw); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	confirmHeld(t, f, founderOwner, "c1@outlook.com")
	last := f.sender.out[len(f.sender.out)-1]
	if last.rcpt != "dan@dan.example" || !strings.HasPrefix(last.from, "reply+b.") {
		t.Fatalf("start left as %q to %q", last.from, last.rcpt)
	}
	before := len(f.sender.out)
	if _, err := f.relay.Handle(context.Background(), "", last.from, dsnWith("a", "dan@dan.example", "", serviceID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before+1 {
		t.Fatalf("%d notes, want 1", len(f.sender.out)-before)
	}
	if n := f.sender.out[before]; n.rcpt != founderOwner || n.from != "founder@example.com" || !strings.Contains(noteText(t, n.raw), "your mail to dan@dan.example") {
		t.Fatalf("note %q -> %q:\n%s", n.from, n.rcpt, noteText(t, n.raw))
	}
}

// A long reply prefix leaves no room for the recipient tag in the 64 octets
// of a local part (RFC 5321 section 4.5.3.1.1).
func TestALongReplyPrefixKeepsTheBounceAddressInItsLimit(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	token := f.forward(t)
	f.relay.cfg.ReplyPrefix = strings.Repeat("r", 40) + "+"
	from, err := f.relay.envelopeFrom(ctx, token, "support@example.com", "jane@customer.example")
	if err != nil {
		t.Fatal(err)
	}
	if local, _, _ := strings.Cut(from, "@"); len(local) > 64 || !strings.Contains(local, "+b.") {
		t.Fatalf("local part of %d octets: %s", len(local), from)
	}
}

// After a reply to several people the bounce address names none of them, so
// a report the relay can't read must not be pinned on the first.
func TestAnUnreadableReportOnAReplyToSeveralNamesThemAll(t *testing.T) {
	f := serviceFixture(t, true)
	out := f.ownerTo(t, f.forwardRaw(t, dmarcPass+groupMail))
	before := len(f.sender.out)
	if _, err := f.relay.Handle(context.Background(), "", out[0].from, dsnWith("a", "b.new@elsewhere.example", "", serviceID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before+1 {
		t.Fatalf("%d notes, want 1", len(f.sender.out)-before)
	}
	if note := noteText(t, f.sender.out[before].raw); !strings.Contains(note, "in the conversation with jane@customer.example, bob@customer.example, carol@partner.example") {
		t.Fatalf("note:\n%s", note)
	}
}

// A report whose note fails comes again. It counts against the address once,
// however late it comes, and waits while the first note may have arrived.
func TestAReportThatComesAgainCountsOnce(t *testing.T) {
	const jane = "jane@customer.example"
	f := serviceFixture(t, false)
	ctx := context.Background()
	out := f.ownerTo(t, f.forward(t))
	report := dsnWith("a", jane, "", serviceID, "failed", "5.1.1")
	before := len(f.sender.out)
	f.sender.err = fmt.Errorf("send: %w", smtpout.AfterDataError{Err: io.ErrUnexpectedEOF})
	if _, err := f.relay.Handle(ctx, "", out[0].from, report); err == nil {
		t.Fatal("a failed note was not reported back")
	}
	f.sender.err = nil
	if _, err := f.relay.Handle(ctx, "", out[0].from, report); !errors.Is(err, ErrInFlight) {
		t.Fatalf("a second note went out at once: %v", err)
	}
	f.at(25 * time.Hour)
	if _, err := f.relay.Handle(ctx, "", out[0].from, report); err != nil {
		t.Fatal(err)
	}
	if n := len(f.sender.out) - before; n != 1 {
		t.Fatalf("%d notes, want 1", n)
	}
	if f.stopped(t, jane) {
		t.Fatal("one report that came twice stopped the address")
	}
}

// The time for a request can run out while the note is being sent. The
// report must still be taken when it comes again.
func TestAReportOutOfTimeIsTakenAgain(t *testing.T) {
	f := serviceFixture(t, false)
	out := f.ownerTo(t, f.forward(t))
	report := dsnWith("a", "jane@customer.example", "", serviceID, "failed", "5.1.1")
	ctx, cancel := context.WithCancel(context.Background())
	f.relay.send = cancelSender(cancel)
	if _, err := f.relay.Handle(ctx, "", out[0].from, report); err == nil {
		t.Fatal("a failed note was not reported back")
	}
	f.relay.send = f.sender
	before := len(f.sender.out)
	if _, err := f.relay.Handle(context.Background(), "", out[0].from, report); err != nil || len(f.sender.out) != before+1 {
		t.Fatalf("%v, %d notes", err, len(f.sender.out)-before)
	}
}

// cancelSender ends the request's context during a send.
type cancelSender context.CancelFunc

func (c cancelSender) Send(ctx context.Context, _, _ string, _ []byte) error {
	c()
	return ctx.Err()
}

// A day full of automatic answers does not use up the notes for bounces, and
// a note names only the people the mail did not reach.
func TestAutomaticAnswersLeaveRoomForBounces(t *testing.T) {
	f := serviceFixture(t, true)
	out := f.ownerTo(t, f.forwardRaw(t, dmarcPass+groupMail))
	for i := range ownerBounceDailyLimit + 5 {
		away := crlf(fmt.Sprintf("From: MAILER-DAEMON@us-east-2.amazonses.com\nTo: x@example.com\nSubject: Out of office\nMessage-ID: <away%d@amazonses.com>\n\nAway.\n", i))
		if _, err := f.relay.Handle(context.Background(), "", out[0].from, []byte(away)); err != nil {
			t.Fatal(err)
		}
	}
	before := len(f.sender.out)
	report := strings.Replace(string(dsnWith("a", "bob@customer.example", "", serviceID, "failed", "5.1.1")), "Diagnostic-Code: smtp; 550 5.1.1 user unknown\r\n",
		"\r\nFinal-Recipient: rfc822; jane@customer.example\r\nAction: relayed\r\nStatus: 2.0.0\r\n", 1)
	if _, err := f.relay.Handle(context.Background(), "", out[0].from, []byte(report)); err != nil || len(f.sender.out) != before+1 {
		t.Fatalf("%v, %d notes for a bounce", err, len(f.sender.out)-before)
	}
	if note := noteText(t, f.sender.out[before].raw); !strings.Contains(note, "could not deliver your mail to bob@customer.example. ") {
		t.Fatalf("note:\n%s", note)
	}
}

// The relay can stop while a note is being sent. The report is not seen yet
// then, so it is taken when it comes again.
func TestAReportSurvivesACrashDuringItsNote(t *testing.T) {
	f := serviceFixture(t, false)
	out := f.ownerTo(t, f.forward(t))
	report := dsnWith("a", "jane@customer.example", "", serviceID, "failed", "5.1.1")
	f.relay.send = cancelSender(func() { panic("stop") })
	func() {
		defer func() { _ = recover() }()
		_, _ = f.relay.Handle(context.Background(), "", out[0].from, report)
	}()
	f.relay.send = f.sender
	before := len(f.sender.out)
	for range 2 {
		if _, err := f.relay.Handle(context.Background(), "", out[0].from, report); err != nil || len(f.sender.out) != before+1 {
			t.Fatalf("%v, %d notes, want 1", err, len(f.sender.out)-before)
		}
	}
}

// The tag names the person also when the mail's sender keeps it from acting.
func TestATagNamesThePersonWhateverTheSender(t *testing.T) {
	f := serviceFixture(t, false)
	out := f.ownerTo(t, f.forward(t))
	before := len(f.sender.out)
	if _, err := f.relay.Handle(context.Background(), "bounces@mx.customer.example", out[0].from, dsnWith("a", "j.doe@elsewhere.example", "", serviceID, "failed", "5.1.1")); err != nil || len(f.sender.out) != before+1 {
		t.Fatalf("%v, %d notes", err, len(f.sender.out)-before)
	}
	if note := noteText(t, f.sender.out[before].raw); !strings.Contains(note, "your mail to jane@customer.example.") {
		t.Fatalf("note:\n%s", note)
	}
}

// The same report at two addresses of the conversation at once makes one
// note.
func TestOneReportAtTwoAddressesMakesOneNote(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	out := f.ownerTo(t, f.forward(t))
	report := dsnWith("a", "jane@customer.example", "", serviceID, "failed", "5.1.1")
	local, dom, _ := strings.Cut(out[0].from, "@")
	untagged := local[:strings.LastIndex(local, ".")] + "@" + dom
	before := len(f.sender.out)
	var second error
	f.relay.send = &duringSend{fakeSender: f.sender, do: func() { _, second = f.relay.Handle(ctx, "", untagged, report) }}
	if _, err := f.relay.Handle(ctx, "", out[0].from, report); err != nil {
		t.Fatal(err)
	}
	if n := len(f.sender.out) - before; n != 1 || !errors.Is(second, ErrInFlight) {
		t.Fatalf("%d notes, second copy %v, want 1 and ErrInFlight", n, second)
	}
}

// duringSend runs do once while a mail is being sent.
type duringSend struct {
	*fakeSender
	do func()
}

func (d *duringSend) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	if do := d.do; do != nil {
		d.do = nil
		do()
	}
	return d.fakeSender.Send(ctx, from, rcpt, raw)
}

// illegalFile is what Amazon SES answers to a file type it does not take.
var illegalFile = fmt.Errorf("smtp send: %w", &textproto.Error{Code: 554, Msg: "Transaction failed: Illegal filename 'setup.exe'."})

// refuseIf refuses every mail that contains text and hands the rest on.
type refuseIf struct {
	text string
	err  error
	next *fakeSender
}

func (f *refuseIf) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	if strings.Contains(string(raw), f.text) {
		return f.err
	}
	return f.next.Send(ctx, from, rcpt, raw)
}

// unwrapped is a sent note with its quoted-printable line breaks undone.
func unwrapped(s sent) string { return strings.ReplaceAll(string(s.raw), "=\r\n", "") }

// The service refuses a customer's mail for a file in it. The sender's server
// is told why without the service's own words, and the owner gets a note.
func TestARefusedForwardReachesTheOwnerAsANote(t *testing.T) {
	f := serviceFixture(t, false)
	f.relay.send = &refuseIf{text: "MZ-program", err: illegalFile, next: f.sender}
	mailWith := func(n int) string {
		m := strings.Replace(customerMail, "<c1@", fmt.Sprintf("<c%d@", n), 1)
		return m + "MZ-program\n"
	}
	_, err := handleMail(t, f, mailWith(1))
	var rej Rejected
	if !errors.As(err, &rej) {
		t.Fatalf("got %v, want Rejected", err)
	}
	if !strings.Contains(rej.Reason, "554") || !strings.Contains(rej.Reason, "file type of an attachment") || strings.Contains(rej.Reason, "setup.exe") {
		t.Fatalf("the sender is told %q", rej.Reason)
	}
	if len(f.sender.out) != 1 || f.sender.out[0].rcpt != "owner@gmail.example" || f.sender.out[0].from != "support@example.com" {
		t.Fatalf("notes: %+v", f.sender.out)
	}
	note := unwrapped(f.sender.out[0])
	for _, want := range []string{"jane@customer.example", "554 Transaction failed: Illegal filename 'setup.exe'.", "The server that sent it was told"} {
		if !strings.Contains(note, want) {
			t.Fatalf("note lacks %q:\n%s", want, note)
		}
	}
	if _, err := handleMail(t, f, mailWith(1)); !errors.As(err, &rej) || len(f.sender.out) != 1 {
		t.Fatalf("the same mail again: %v, %d notes", err, len(f.sender.out))
	}
	for n := 2; n < 3*refusedNoteSenderLimit; n++ {
		if _, err := handleMail(t, f, mailWith(n)); !errors.As(err, &rej) {
			t.Fatalf("mail %d: %v", n, err)
		}
	}
	if len(f.sender.out) != refusedNoteSenderLimit {
		t.Fatalf("%d notes about one sender in a day, want %d", len(f.sender.out), refusedNoteSenderLimit)
	}
	for n := range 3 * refusedNoteDailyLimit {
		d := fmt.Sprintf("shop%d.example", n)
		m := strings.ReplaceAll(mailWith(n), "customer.example", d)
		if _, err := f.relay.Handle(context.Background(), "jane@"+d, "support@example.com", []byte(crlf(dmarcPassFor(d)+m))); !errors.As(err, &rej) {
			t.Fatalf("mail from %s: %v", d, err)
		}
	}
	if len(f.sender.out) != refusedNoteDailyLimit {
		t.Fatalf("%d notes in a day, want %d", len(f.sender.out), refusedNoteDailyLimit)
	}
}

// dmarcPassFor is the edge's result for a mail that proved the domain d.
func dmarcPassFor(d string) string {
	return "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=" + d + "\n"
}

// Answers go to Reply-To, but the note says who the mail is from.
func TestARefusedMailNoteNamesTheSenderAndTheReplyAddress(t *testing.T) {
	f := serviceFixture(t, false)
	f.relay.send = &refuseIf{text: "ESP32", err: illegalFile, next: f.sender}
	if _, err := handleMail(t, f, dmarcFail+strings.Replace(customerMail, "To: ", "Reply-To: boss@bank.example\nTo: ", 1)); !errors.As(err, new(Rejected)) {
		t.Fatal(err)
	}
	if note := unwrapped(f.sender.out[0]); !strings.Contains(note, "A mail that says it is from jane@customer.example (replies go to boss@bank.example) to support@example.com did not reach you.") {
		t.Fatal(note)
	}
}

// A mail that was held and then released has no server left to hear of the
// refusal, so it stays held until the owner's note is out.
func TestAReleasedMailThatIsRefusedStaysUntilTheNoteIsOut(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	f.relay.cfg.DMARCPolicy = DMARCHold
	if res, err := handleMail(t, f, dmarcFail+customerMail); err != nil || res != Held {
		t.Fatalf("%v %v", res, err)
	}
	list, err := f.relay.store.ListQuarantine(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("held %d %v", len(list), err)
	}
	if ok, err := f.relay.store.ReleaseQuarantine(ctx, list[0].ID); !ok || err != nil {
		t.Fatal(err)
	}
	before := len(f.sender.out)
	busy := &refuseIf{text: "was refused", err: &textproto.Error{Code: 454, Msg: "Throttling failure"}, next: f.sender}
	f.relay.send = &refuseIf2{refuseIf{text: "ESP32", err: illegalFile}, busy}
	if n, err := f.relay.ForwardReleased(ctx); n != 0 || err != nil {
		t.Fatalf("left the quarantine without a word: %d %v", n, err)
	}
	f.relay.send = &refuseIf{text: "ESP32", err: illegalFile, next: f.sender}
	if n, err := f.relay.ForwardReleased(ctx); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if len(f.sender.out) != before+1 || !strings.Contains(unwrapped(f.sender.out[before]), "Nothing was sent back to them.") {
		t.Fatalf("notes: %d", len(f.sender.out)-before)
	}
}

// refuseIf2 is refuseIf in front of another one.
type refuseIf2 struct {
	refuseIf
	then *refuseIf
}

func (f *refuseIf2) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	if strings.Contains(string(raw), f.text) {
		return f.err
	}
	return f.then.Send(ctx, from, rcpt, raw)
}

// A refusal that only holds a mail back makes no such note. With own delivery
// it is the owner's own mail server that refuses, and the note says so.
func TestTheRefusedMailNoteInOtherCases(t *testing.T) {
	f := serviceFixture(t, false)
	f.relay.send = &refuseIf{text: "ESP32", err: &textproto.Error{Code: 454, Msg: "Throttling failure"}, next: f.sender}
	if _, err := handleMail(t, f, customerMail); err == nil || errors.As(err, new(Rejected)) {
		t.Fatalf("got %v, want a temporary error", err)
	}
	if len(f.sender.out) != 0 {
		t.Fatalf("%d notes sent, want none", len(f.sender.out))
	}
	f.relay.cfg.ServiceBounces, f.relay.cfg.BounceAddress = false, true
	f.relay.send = &refuseIf{text: "ESP32", err: illegalFile, next: f.sender}
	if _, err := handleMail(t, f, customerMail); !errors.As(err, new(Rejected)) {
		t.Fatalf("got %v, want Rejected", err)
	}
	if len(f.sender.out) != 1 || !strings.Contains(unwrapped(f.sender.out[0]), "The mail server of your own mailbox refused to take it.") {
		t.Fatalf("notes: %+v", f.sender.out)
	}
}

// A stranger's Subject can't write lines of its own into the note.
func TestOneLine(t *testing.T) {
	for in, want := range map[string]string{
		"a\r\nIts answer: 250 fine\tb": "a Its answer: 250 fine b",
		"in\u202evoice\x00 \u200b1":    "invoice 1",
		strings.Repeat("é", 300):       strings.Repeat("é", 200) + "...",
		"bad\xffutf8":                  "bad?utf8",
	} {
		if got := oneLine(in); got != want {
			t.Errorf("oneLine(%q) = %q, want %q", in, got, want)
		}
	}
}

// The service refuses the note because of what its report holds. The owner
// then gets the note without the report, once.
func TestABounceNoteTheServiceRefusesGoesWithoutItsReport(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	out := f.ownerTo(t, f.forward(t))
	before := len(f.sender.out)
	f.relay.send = &refuseIf{text: "message/rfc822", err: illegalFile, next: f.sender}
	report := dsnWith("a", "jane@customer.example", "", serviceID, "failed", "5.1.1")
	for range 2 {
		if _, err := f.relay.Handle(ctx, "", out[0].from, report); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.sender.out) != before+1 {
		t.Fatalf("%d notes sent, want 1", len(f.sender.out)-before)
	}
	note := unwrapped(f.sender.out[before])
	if !strings.Contains(note, "could not deliver your mail to jane@customer.example") || !strings.Contains(note, "report itself is not attached") ||
		strings.Contains(note, "Its report is attached") {
		t.Fatalf("note:\n%s", note)
	}
}

// A report that the owner's own mailbox refused a mail can't go to that
// mailbox, so it is listed with the failed sends, once a day.
func TestAReportOnTheOwnMailboxIsListed(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	for _, id := range []string{"a", "b"} {
		if _, err := f.relay.Handle(ctx, "", "support@example.com", dsnWith(id, "owner@gmail.example", "", serviceID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
	}
	list, err := f.relay.store.ListFailures(ctx, 10)
	if err != nil || len(list) != 1 || list[0].Rcpt != "owner@gmail.example" || !strings.Contains(list[0].Reason, "a mail to your own mailbox was not delivered 5.1.1") {
		t.Fatalf("failures %+v, %v", list, err)
	}
	if len(f.sender.out) != 0 {
		t.Fatal("a note went to the mailbox that refuses mail")
	}
}
