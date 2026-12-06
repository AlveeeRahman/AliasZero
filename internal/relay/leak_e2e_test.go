package relay

// Leak tests end to end through Relay.Handle.

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func gmailReply(token string) string {
	return crlf(`From: Owner Name <owner@gmail.example>
To: Jane Doe <reply+` + token + `@example.com>
Subject: Re: Question about GlassVGL
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <CAowner9@mail.gmail.example>
In-Reply-To: <c1@customer.example>
References: <c1@customer.example>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="000000000000a1b2c3"

--000000000000a1b2c3
Content-Type: text/plain; charset="UTF-8"

One more thing.

On Mon, Nov 30, 2026 at 7:30 AM Owner Name <owner@gmail.example> wrote:
> Yes, it runs.

--000000000000a1b2c3
Content-Type: text/html; charset="UTF-8"

<div dir="ltr">One more thing.</div><br><div class="gmail_quote"><div dir="ltr" class="gmail_attr">On Mon, Nov 30, 2026 at 7:30 AM Owner Name &lt;<a href="mailto:owner@gmail.example">owner@gmail.example</a>&gt; wrote:<br></div><blockquote class="gmail_quote">Yes, it runs.</blockquote></div>

--000000000000a1b2c3--
`)
}

// The owner follows up on their own reply in Gmail. The name must leave the
// HTML part, which most customers see, as well as the text part.
func TestTheOwnersNameLeavesTheGmailHTMLQuoteToo(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	if _, err := f.reply(t, token, f.sign(t, gmailReply(token))); err != nil {
		t.Fatal(err)
	}
	out := sentBody(f)
	if bytes.Contains(out, []byte("Owner Name")) {
		t.Errorf("LEAK: owner's name reaches the customer:\n%s", out)
	}
}

// A start message that answers the owner's own earlier start message. The
// owner's mailbox is on a custom domain, so the provider's Message-ID
// domain differs from the mailbox domain (Google Workspace, Microsoft 365).
// The provider's id must not reach the customer.
func TestAStartAnsweringTheOwnersOwnStartUsesTheOutwardID(t *testing.T) {
	f := newFixture(t)
	to := StartAddress("reply+", "example.com", "dan@dan.example")
	first := strings.NewReplacer(
		"Message-ID: <CAstart1@mail.gmail.example>", "Message-ID: <CAfirst@mail.workspace-provider.example>",
		"In-Reply-To: <d1@dan.example>\r\n", "",
		"References: <d0@dan.example> <CAold@mail.gmail.example> <d1@dan.example>\r\n", "",
	).Replace(ownerStartMail(to))
	if _, err := f.relay.Handle(context.Background(), envFrom, to, f.sign(t, first)); err != nil {
		t.Fatal(err)
	}
	outID1 := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Message-Id")
	second := strings.NewReplacer(
		"Message-ID: <CAstart1@mail.gmail.example>", "Message-ID: <CAsecond@mail.workspace-provider.example>",
		"In-Reply-To: <d1@dan.example>", "In-Reply-To: <CAfirst@mail.workspace-provider.example>",
		"References: <d0@dan.example> <CAold@mail.gmail.example> <d1@dan.example>", "References: <CAfirst@mail.workspace-provider.example>",
	).Replace(ownerStartMail(to))
	if _, err := f.relay.Handle(context.Background(), envFrom, to, f.sign(t, second)); err != nil {
		t.Fatal(err)
	}
	m := header(t, f.sender.out[len(f.sender.out)-1].raw)
	t.Logf("first outward id %s; second In-Reply-To %q References %q", outID1, m.Header.Get("In-Reply-To"), m.Header.Get("References"))
	if strings.Contains(m.Header.Get("In-Reply-To")+m.Header.Get("References"), "workspace-provider") {
		t.Errorf("LEAK and broken threading: owner provider id sent to the customer instead of %s", outID1)
	}
}

// Subject and the top-level Content-Type and Content-Disposition are copied
// from the owner's mail, so they are scrubbed too, and a single-part reply
// keeps its Content-Disposition.
func TestTheTopLevelSubjectAndFileNameAreRewritten(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	raw := crlf(`From: Owner Name <owner@gmail.example>
To: Jane Doe <reply+` + token + `@example.com>
Subject: Re: Question (sent from owner@gmail.example)
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <CAowner8@mail.gmail.example>
In-Reply-To: <c1@customer.example>
MIME-Version: 1.0
Content-Type: application/pdf; name="invoice for owner@gmail.example (1).pdf"
Content-Disposition: attachment; filename="invoice for owner@gmail.example (1).pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQK
`)
	if _, err := f.reply(t, token, f.sign(t, raw)); err != nil {
		t.Fatal(err)
	}
	s := f.sender.out[len(f.sender.out)-1].raw
	head := string(s[:bytes.Index(s, []byte("\r\n\r\n"))])
	if strings.Contains(head, "owner@gmail.example") {
		t.Errorf("LEAK in top-level header:\n%s", head)
	}
	if !strings.Contains(head, "Content-Disposition") {
		t.Errorf("Content-Disposition dropped from a single-part reply:\n%s", head)
	}
}

// Header injection through an encoded customer display name, forward side.
func TestAnEncodedCustomerNameCannotAddAHeader(t *testing.T) {
	f := newFixture(t)
	m := strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>", "From: =?utf-8?Q?Jane=0D=0ABcc:_x@evil.example?= <jane@customer.example>", 1)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(m))); err != nil {
		t.Logf("refused, which is safe: %v", err)
		return
	}
	s := f.sender.out[len(f.sender.out)-1].raw
	if bytes.Contains(s, []byte("\r\nBcc:")) {
		t.Errorf("header injection:\n%s", s)
	}
}

// Anyone can build a start address. The refusal a stranger gets must not
// tell whether a guessed address is the owner's, neither through the start
// address nor through a forged From.
func TestAStartAddressDoesNotConfirmAGuessOfTheOwnersAddress(t *testing.T) {
	f := newFixture(t)
	probe := func(rcpt, from string) string {
		m := "From: " + from + "\nTo: " + rcpt + "\nSubject: hi\nDate: Mon, 30 Nov 2026 08:00:00 +0000\nMessage-ID: <p" + rcpt + ">\nContent-Type: text/plain\n\nhi\n"
		_, err := f.relay.Handle(context.Background(), envFrom, rcpt, []byte(crlf(m)))
		if err == nil {
			return "accepted"
		}
		return err.Error()
	}
	right := probe("reply+new.owner=gmail.example@example.com", "Stranger <stranger@elsewhere.example>")
	wrong := probe("reply+new.someone=gmail.example@example.com", "Stranger <stranger@elsewhere.example>")
	t.Logf("guess right: %s\nguess wrong: %s", right, wrong)
	if right != wrong {
		t.Errorf("ORACLE 1: a stranger learns whether owner@gmail.example is the owner's mailbox")
	}
	right = probe("reply+new.jane=customer.example@example.com", "x <owner@gmail.example>")
	wrong = probe("reply+new.jane=customer.example@example.com", "x <someone@gmail.example>")
	t.Logf("forged From right: %s\nforged From wrong: %s", right, wrong)
	if right != wrong {
		t.Errorf("ORACLE 2: a forged From tells a stranger whether the guess is the owner")
	}
}
