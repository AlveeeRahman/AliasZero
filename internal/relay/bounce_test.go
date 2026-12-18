package relay

import (
	"context"
	"strings"
	"testing"
)

func dsnFor(to, origID, action, status string) []byte {
	return []byte(crlf(`From: Mail Delivery System <mailer-daemon@customer.example>
To: x@example.com
Subject: Undelivered Mail Returned to Sender
Date: Mon, 30 Nov 2026 10:00:00 +0000
Message-ID: <dsn-` + action + `@customer.example>
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="r1"

--r1
Content-Type: text/plain

Your message could not be delivered.
--r1
Content-Type: message/delivery-status

Reporting-MTA: dns; mx.customer.example

Final-Recipient: rfc822; ` + to + `
Action: ` + action + `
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

// With bounce addresses on, an owner's reply leaves with a VERP envelope
// sender, and a failure report sent there reaches the owner, stops the
// customer address and can never bounce back itself.
func TestABounceOfAnOwnerReplyReachesTheOwner(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.BounceAddress = true
	token := f.forward(t)
	if res, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil || res != Replied {
		t.Fatalf("reply: %v %v", res, err)
	}
	out := f.sender.out[len(f.sender.out)-1]
	if out.from != "reply+b."+token+"@example.com" {
		t.Fatalf("envelope sender %q", out.from)
	}
	origID := header(t, out.raw).Header.Get("Message-Id")

	before := len(f.sender.out)
	res, err := f.relay.Handle(context.Background(), "", out.from, dsnFor("jane@customer.example", origID, "failed", "5.1.1"))
	if err != nil || res != Dropped {
		t.Fatalf("report: %v %v", res, err)
	}
	if len(f.sender.out) != before+1 {
		t.Fatalf("report not passed on: %d sent", len(f.sender.out)-before)
	}
	note := f.sender.out[before]
	if note.rcpt != f.relay.cfg.ForwardTo || note.from != "" {
		t.Fatalf("note %q -> %q, want the null sender to the owner", note.from, note.rcpt)
	}
	body := noteText(t, note.raw)
	for _, want := range []string{"was not delivered", "550 5.1.1 user unknown", "message/rfc822", "can be forged", "still sends to jane@customer.example"} {
		if !strings.Contains(body, want) {
			t.Fatalf("note lacks %q", want)
		}
	}
	// One report never stops an address (RFC 3464 appendix C).
	if _, err := f.relay.store.Suppressed(context.Background(), "jane@customer.example"); err == nil {
		t.Fatal("a single report stopped the customer address")
	}

	// The same report again is passed on once.
	if _, err := f.relay.Handle(context.Background(), "", out.from, dsnFor("jane@customer.example", origID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before+1 {
		t.Fatal("a repeated report was passed on twice")
	}
}

// A report that came back to the support address is matched by the
// Message-ID it quotes.
func TestABounceAtTheSupportAddressIsMatchedByMessageID(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	out := f.sender.out[len(f.sender.out)-1]
	if out.from != "support@example.com" {
		t.Fatalf("bounce addresses off, envelope sender %q", out.from)
	}
	origID := header(t, out.raw).Header.Get("Message-Id")
	before := len(f.sender.out)
	if _, err := f.relay.Handle(context.Background(), "", "support@example.com", dsnFor("jane@customer.example", origID, "delayed", "4.4.1")); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before+1 || !strings.Contains(string(f.sender.out[before].raw), "delayed") {
		t.Fatal("report not passed on")
	}
	if _, err := f.relay.store.Suppressed(context.Background(), "jane@customer.example"); err == nil {
		t.Fatal("a delay stopped the address")
	}
}

// A report on a forward to the owner, or any other mail to a bounce
// address, is dropped and sends nothing.
func TestOnlyReportsOnOwnerMailArePassedOn(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.BounceAddress = true
	token := f.forward(t)
	fwdID := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Message-Id")
	before := len(f.sender.out)
	if _, err := f.relay.Handle(context.Background(), "", "support@example.com", dsnFor(f.relay.cfg.ForwardTo, fwdID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(context.Background(), "", "reply+b."+token+"@example.com", dsnFor(f.relay.cfg.ForwardTo, fwdID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(context.Background(), envFrom, "reply+b."+token+"@example.com", []byte(crlf(customerMail))); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before {
		t.Fatalf("%d notes sent for reports not about owner mail", len(f.sender.out)-before)
	}
}

// A mail system between the reporting server and the relay may put a
// mailer-daemon or postmaster address in place of the null sender. The
// report still reaches the owner. Any other sender at a bounce address is
// dropped, report or not.
func TestABounceWithARewrittenNullSenderReachesTheOwner(t *testing.T) {
	for _, tc := range []struct {
		name, envFrom string
		passed        bool
	}{
		{"empty", "", true},
		{"angle", "<>", true},
		{"mailer-daemon", "MAILER-DAEMON@mx.customer.example", true},
		{"postmaster", "<postmaster@customer.example>", true},
		{"person", "jane@customer.example", false},
		{"no-domain", "mailer-daemon", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.relay.cfg.BounceAddress = true
			token := f.forward(t)
			if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
				t.Fatal(err)
			}
			out := f.sender.out[len(f.sender.out)-1]
			origID := header(t, out.raw).Header.Get("Message-Id")
			before := len(f.sender.out)
			res, err := f.relay.Handle(context.Background(), tc.envFrom, out.from, dsnFor("jane@customer.example", origID, "failed", "5.1.1"))
			if err != nil || res != Dropped {
				t.Fatalf("report: %v %v", res, err)
			}
			if got := len(f.sender.out) - before; (got == 1) != tc.passed {
				t.Fatalf("envelope sender %q: %d notes sent", tc.envFrom, got)
			}
		})
	}
}

func TestSenderKindNamesTheShapeOnly(t *testing.T) {
	for in, want := range map[string]string{
		"": "empty", " <> ": "angle", "MAILER-DAEMON@mx.example": "mailer-daemon",
		"<postmaster@x.example>": "postmaster", "jane@customer.example": "other",
	} {
		if got := senderKind(in); got != want {
			t.Errorf("senderKind(%q) = %q, want %q", in, got, want)
		}
	}
}
