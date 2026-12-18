package relay

import (
	"bytes"
	"context"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"strings"
	"testing"
	"time"
)

// dsnWith is a delivery report with its own Message-ID, a Final-Recipient
// and, when orig is set, an Original-Recipient.
func dsnWith(id, final, orig, origID, action, status string) []byte {
	fields := "Final-Recipient: rfc822; " + final + "\n"
	if orig != "" {
		fields = "Original-Recipient: rfc822; " + orig + "\n" + fields
	}
	return []byte(crlf(`From: Mail Delivery System <mailer-daemon@customer.example>
To: x@example.com
Subject: Undelivered Mail Returned to Sender
Date: Mon, 30 Nov 2026 10:00:00 +0000
Message-ID: <` + id + `@customer.example>
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="r1"

--r1
Content-Type: text/plain

Your message could not be delivered.
--r1
Content-Type: message/delivery-status

Reporting-MTA: dns; mx.customer.example

` + fields + `Action: ` + action + `
Status: ` + status + `
Diagnostic-Code: smtp; 550 5.1.1 user unknown

--r1
Content-Type: text/rfc822-headers

From: "Example Support" <support@example.com>
Message-ID: ` + origID + `
Subject: Re: Question about GlassVGL

--r1--
`))
}

// noteText is the decoded text part of a note that passes on a report.
func noteText(t *testing.T, raw []byte) string {
	t.Helper()
	m := header(t, raw)
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := multipart.NewReader(bytes.NewReader(m.Body), params["boundary"]).NextPart()
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(quotedprintable.NewReader(p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n" + string(raw)
}

// bounceSetup sends one owner reply with bounce addresses on and returns
// the fixture, the conversation token, the reply's envelope sender and the
// Message-ID the customer saw.
func bounceSetup(t *testing.T) (*fixture, string, string, string) {
	t.Helper()
	f := newFixture(t)
	f.relay.cfg.BounceAddress = true
	token := f.forward(t)
	if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	out := f.sender.out[len(f.sender.out)-1]
	return f, token, out.from, header(t, out.raw).Header.Get("Message-Id")
}

func (f *fixture) at(d time.Duration) {
	base := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	f.relay.now = func() time.Time { return base.Add(d) }
}

func (f *fixture) stopped(t *testing.T, addr string) bool {
	t.Helper()
	_, err := f.relay.store.Suppressed(context.Background(), addr)
	return err == nil
}

// RFC 3464 section 4.1: "DSNs may be forged as easily as ordinary Internet
// electronic mail", including "a falsified Final-Recipient address". A
// report naming an address that is not in the conversation changes nothing
// and sends no note, however often it comes.
func TestAForgedReportOnAnotherAddressChangesNothing(t *testing.T) {
	f, _, bounceAddr, origID := bounceSetup(t)
	ctx := context.Background()
	before := len(f.sender.out)
	for i, d := range []time.Duration{0, 25 * time.Hour, 50 * time.Hour} {
		f.at(d)
		id := "forged-" + string(rune('a'+i))
		if res, err := f.relay.Handle(ctx, "", bounceAddr, dsnWith(id, "victim@other.example", "", origID, "failed", "5.1.1")); err != nil || res != Dropped {
			t.Fatalf("report: %v %v", res, err)
		}
	}
	if f.stopped(t, "victim@other.example") {
		t.Fatal("a report on an address outside the conversation stopped it")
	}
	if n := len(f.sender.out) - before; n != 0 {
		t.Fatalf("%d notes sent for reports on another address", n)
	}
}

// RFC 3464 appendix C: act "only on the persistence of delivery failure
// over a period of time", not on a single report. A second failure report
// within a day stops nothing. One at least a day after the first does.
func TestARepeatedFailureADayLaterStopsTheAddress(t *testing.T) {
	f, _, bounceAddr, origID := bounceSetup(t)
	ctx := context.Background()
	send := func(id string, d time.Duration) string {
		t.Helper()
		f.at(d)
		before := len(f.sender.out)
		if _, err := f.relay.Handle(ctx, "", bounceAddr, dsnWith(id, "jane@customer.example", "", origID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
		if len(f.sender.out) != before+1 {
			t.Fatalf("report %s not passed on", id)
		}
		return noteText(t, f.sender.out[before].raw)
	}
	send("one", 0)
	if f.stopped(t, "jane@customer.example") {
		t.Fatal("stopped after one report")
	}
	if note := send("two", 2*time.Hour); f.stopped(t, "jane@customer.example") || !strings.Contains(note, "still sends to") {
		t.Fatal("stopped by a second report within a day")
	}
	note := send("three", 25*time.Hour)
	if !f.stopped(t, "jane@customer.example") {
		t.Fatal("not stopped by a failure a day after the first")
	}
	if !strings.Contains(note, "stopped replies and start mail to jane@customer.example") {
		t.Fatalf("note does not say the address was stopped:\n%s", note)
	}
	// Allowing the address again forgets its failures: one new report does
	// not stop it at once.
	if ok, err := f.relay.store.Unsuppress(ctx, "jane@customer.example"); !ok || err != nil {
		t.Fatalf("unsuppress %v %v", ok, err)
	}
	send("four", 30*time.Hour)
	if f.stopped(t, "jane@customer.example") {
		t.Fatal("old failures stopped the address again after unsuppress")
	}
}

// A report that came back to the support address is matched only by the
// Message-ID it quotes, which anyone who got the mail can copy. It is
// passed on, marked, and never stops an address.
func TestAReportAtTheSupportAddressNeverStops(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	origID := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Message-Id")
	ctx := context.Background()
	var note string
	for i, d := range []time.Duration{0, 25 * time.Hour, 50 * time.Hour} {
		f.at(d)
		before := len(f.sender.out)
		if _, err := f.relay.Handle(ctx, "", "support@example.com", dsnWith("s"+string(rune('a'+i)), "jane@customer.example", "", origID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
		if len(f.sender.out) != before+1 {
			t.Fatal("report not passed on")
		}
		note = noteText(t, f.sender.out[before].raw)
	}
	if f.stopped(t, "jane@customer.example") {
		t.Fatal("a report matched by Message-ID stopped the address")
	}
	for _, want := range []string{"can be forged", "did not act on it"} {
		if !strings.Contains(note, want) {
			t.Fatalf("note lacks %q", want)
		}
	}
}

// RFC 3464 section 2.3.1: Original-Recipient is the address "as specified
// by the sender". A receiving server that forwards the mail names the new
// address in Final-Recipient, so the block still counts for the address the
// relay sent to, and only that address is ever stopped. A person kept on Cc
// counts like the customer.
func TestOriginalRecipientAndCcCount(t *testing.T) {
	f, token, bounceAddr, origID := bounceSetup(t)
	ctx := context.Background()
	if _, err := f.relay.store.AddThreadCc(ctx, token, []string{"bob@customer.example"}, 10); err != nil {
		t.Fatal(err)
	}
	bobAddr, err := f.relay.envelopeFrom(ctx, token, "support@example.com", "bob@customer.example")
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range []time.Duration{0, 25 * time.Hour} {
		f.at(d)
		id := "fw" + string(rune('a'+i))
		if _, err := f.relay.Handle(ctx, "", bounceAddr, dsnWith(id, "jane@elsewhere.example", "jane@customer.example", origID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
		if _, err := f.relay.Handle(ctx, "", bobAddr, dsnWith("cc"+id, "bob@customer.example", "", origID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
	}
	if !f.stopped(t, "jane@customer.example") || !f.stopped(t, "bob@customer.example") {
		t.Fatal("conversation addresses not stopped after repeated failures")
	}
	if f.stopped(t, "jane@elsewhere.example") {
		t.Fatal("the forwarded-to address from the report was stopped")
	}
}

// However many reports pass every check, only a few addresses are stopped
// in a day.
func TestReportStopsAreCappedPerDay(t *testing.T) {
	f, _, bounceAddr, origID := bounceSetup(t)
	ctx := context.Background()
	for i := 0; i < reportStopDailyLimit; i++ {
		if err := f.relay.store.AddEvent(ctx, eventReportStop, ""); err != nil {
			t.Fatal(err)
		}
	}
	for i, d := range []time.Duration{0, 25 * time.Hour} {
		f.at(d)
		if _, err := f.relay.Handle(ctx, "", bounceAddr, dsnWith("cap"+string(rune('a'+i)), "jane@customer.example", "", origID, "failed", "5.1.1")); err != nil {
			t.Fatal(err)
		}
	}
	if f.stopped(t, "jane@customer.example") {
		t.Fatal("an address was stopped past the daily limit")
	}
}
