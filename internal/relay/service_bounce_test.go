package relay

import (
	"context"
	"net/mail"
	"strings"
	"testing"
	"time"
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
// envelope sender. They reach the owner as they do at the support address,
// and mail with an empty envelope sender is dropped there as here.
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
		{"complaint, empty sender", "", complaint, Dropped},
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
