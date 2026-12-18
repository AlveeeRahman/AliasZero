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
	if !strings.HasPrefix(out.from, "reply+b.") || !strings.HasSuffix(out.from, "@example.com") {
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
	bounce, err := f.relay.store.BounceToken(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	before := len(f.sender.out)
	if _, err := f.relay.Handle(context.Background(), "", "support@example.com", dsnFor(f.relay.cfg.ForwardTo, fwdID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(context.Background(), "", "reply+b."+bounce+"@example.com", dsnFor(f.relay.cfg.ForwardTo, fwdID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(context.Background(), envFrom, "reply+b."+bounce+"@example.com", []byte(crlf(customerMail))); err != nil {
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

// The envelope sender of an owner's mail ends up in the customer's copy as
// its Return-Path (RFC 5321 section 4.4). Its bounce token must not be the
// reply token, and must not open the conversation as a reply address.
func TestTheBounceAddressDoesNotShowTheReplyToken(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.BounceAddress = true
	token := f.forward(t)
	if res, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil || res != Replied {
		t.Fatalf("reply: %v %v", res, err)
	}
	from := f.sender.out[len(f.sender.out)-1].from
	local, _, _ := strings.Cut(from, "@")
	bounce := strings.TrimPrefix(local, "reply+b.")
	if strings.Contains(from, token) {
		t.Fatalf("envelope sender %q shows the reply token %q", from, token)
	}
	if bounce == "" || bounce == local {
		t.Fatalf("envelope sender %q is not a bounce address", from)
	}

	// The same conversation always gets the same bounce address.
	if res, err := f.reply(t, token, f.sign(t, strings.Replace(ownerReply(token), "<CAowner1@mail.gmail.example>", "<CAowner2@mail.gmail.example>", 1))); err != nil || res != Replied {
		t.Fatalf("second reply: %v %v", res, err)
	}
	if again := f.sender.out[len(f.sender.out)-1].from; again != from {
		t.Fatalf("second reply left as %q, first as %q", again, from)
	}

	// The bounce token is no reply address: a signed owner reply sent to
	// reply+<bounce token>@ is refused like any unknown conversation.
	before := len(f.sender.out)
	res, err := f.reply(t, bounce, f.sign(t, strings.Replace(ownerReply(bounce), "<CAowner1@mail.gmail.example>", "<CAowner3@mail.gmail.example>", 1)))
	if err == nil && res == Replied {
		t.Fatal("the bounce token opened the conversation as a reply address")
	}
	for _, s := range f.sender.out[before:] {
		if s.rcpt == "jane@customer.example" {
			t.Fatal("mail to reply+<bounce token> reached the customer")
		}
	}

	// And the reply token no longer opens bounce handling.
	before = len(f.sender.out)
	origID := header(t, f.sender.out[before-1].raw).Header.Get("Message-Id")
	if _, err := f.relay.Handle(context.Background(), "", "reply+b."+token+"@example.com", dsnFor("jane@customer.example", origID, "failed", "5.1.1")); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before {
		t.Fatal("a report to reply+b.<reply token> was passed on")
	}
	if _, err := f.relay.store.Suppressed(context.Background(), "jane@customer.example"); err == nil {
		t.Fatal("a report to reply+b.<reply token> stopped the customer address")
	}
}
