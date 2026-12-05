package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

// ownerMailToSomeoneElse is a mail the owner sent from the personal mailbox
// to a third party, signed by the owner's provider. That third party now
// holds a validly signed owner mail.
func ownerMailToSomeoneElse() string {
	return crlf(`From: Owner Name <owner@gmail.example>
To: Mallory <mallory@attacker.example>
Subject: Re: your invoice
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <CApersonal1@mail.gmail.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Yes, I will pay it today.
`)
}

// signWith signs raw as the owner's provider, covering only keys.
func signWith(t *testing.T, f *fixture, raw string, keys []string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := dkim.Sign(&b, strings.NewReader(raw), &dkim.SignOptions{
		Domain: "gmail.example", Selector: "s1", Signer: f.key, HeaderKeys: keys,
	}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The third party adds one unsigned Cc naming a start address. The DKIM
// signature still verifies, but the Cc is not covered by it, so the mail
// must not go out from support.
func TestAnUnsignedCcCannotAimACapturedOwnerMailAtAStartAddress(t *testing.T) {
	f := newFixture(t)
	signed := signWith(t, f, ownerMailToSomeoneElse(), []string{"From", "To", "Subject", "Date", "Message-ID"})
	victim := StartAddress("reply+", "example.com", "victim@victim.example")
	forged := append([]byte("Cc: <"+victim+">\r\n"), signed...)
	_, err := f.relay.Handle(context.Background(), envFrom, victim, forged)
	var rej Rejected
	if !errors.As(err, &rej) || len(f.sender.out) != 0 {
		t.Fatalf("want a refusal and nothing sent, got %v with %d sends", err, len(f.sender.out))
	}
}

// A provider signature that does not cover To says nothing about where the
// owner sent the mail, so it can't be tied to a reply or start address.
func TestASignatureThatDoesNotCoverToIsRefused(t *testing.T) {
	f := newFixture(t)
	victim := StartAddress("reply+", "example.com", "victim@victim.example")
	raw := strings.Replace(ownerMailToSomeoneElse(), "To: Mallory <mallory@attacker.example>", "To: <"+victim+">", 1)
	_, err := f.relay.Handle(context.Background(), envFrom, victim, signWith(t, f, raw, []string{"From", "Subject", "Date", "Message-ID"}))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "To header") {
		t.Fatalf("want a refusal about To, got %v", err)
	}
	// The same with a captured mail the owner sent to someone else.
	_, err = f.relay.Handle(context.Background(), envFrom, "reply+new.victim=elsewhere.example@example.com",
		signWith(t, f, ownerMailToSomeoneElse(), []string{"From", "Subject", "Date", "Message-ID"}))
	if !errors.As(err, &rej) || len(f.sender.out) != 0 {
		t.Fatalf("want a refusal and nothing sent, got %v with %d sends", err, len(f.sender.out))
	}
}

// Some providers may not sign Date or Message-ID. Their real replies must
// still go out, so only To is required in the signature.
func TestASignatureWithoutDateOrMessageIDIsAccepted(t *testing.T) {
	for _, keys := range [][]string{
		{"From", "To", "Subject", "Message-ID"},
		{"From", "To", "Subject", "Date"},
		{"From", "To"},
	} {
		f := newFixture(t)
		token := f.forward(t)
		if res, err := f.reply(t, token, signWith(t, f, ownerReply(token), keys)); err != nil || res != Replied {
			t.Fatalf("%v: got %v %v", keys, res, err)
		}
	}
}

// A signature made long ago is refused even when the Date header is fresh.
func TestAnOldSignatureTimeIsRefused(t *testing.T) {
	f := newFixture(t)
	// The signer stamps t= with the real clock, so move the relay's clock
	// a month past it and date the mail an hour before that.
	later := time.Now().Add(30 * 24 * time.Hour)
	f.relay.now = func() time.Time { return later }
	token := f.forward(t)
	raw := strings.Replace(ownerReply(token), "Mon, 30 Nov 2026 08:00:00 +0000", later.Add(-time.Hour).Format(time.RFC1123Z), 1)
	_, err := f.reply(t, token, f.sign(t, raw))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "too old") {
		t.Fatalf("want a refusal of the old signature, got %v", err)
	}
}

// Gmail signs Cc when the mail has one. A start address in a signed Cc is
// accepted, the same address in an unsigned Cc is not.
func TestAStartAddressInASignedCcIsAccepted(t *testing.T) {
	to := StartAddress("reply+", "example.com", "dan@dan.example")
	raw := strings.Replace(ownerStartMail(to), "To: Dan <"+to+">", "To: Someone <someone@else.example>\r\nCc: Dan <"+to+">", 1)

	f := newFixture(t)
	signed := signWith(t, f, raw, []string{"From", "To", "Cc", "Subject", "Date", "Message-ID"})
	if res, err := f.relay.Handle(context.Background(), envFrom, to, signed); err != nil || res != Replied {
		t.Fatalf("signed Cc: got %v %v", res, err)
	}

	g := newFixture(t)
	unsigned := signWith(t, g, raw, []string{"From", "To", "Subject", "Date", "Message-ID"})
	var rej Rejected
	if _, err := g.relay.Handle(context.Background(), envFrom, to, unsigned); !errors.As(err, &rej) || len(g.sender.out) != 0 {
		t.Fatalf("unsigned Cc: want a refusal, got %v", err)
	}
}

// A Gmail style signature over from:to:subject:date:message-id still passes.
func TestAGmailStyleSignedReplyStillGoesOut(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	signed := signWith(t, f, ownerReply(token), []string{"From", "To", "Subject", "Date", "Message-ID"})
	if res, err := f.reply(t, token, signed); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
}

// An unsigned Content-Type added on top of a signed reply must not be copied
// into the mail the customer gets.
func TestASecondContentTypeIsRefused(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	forged := append([]byte("Content-Type: text/html; charset=utf-8\r\n"), f.sign(t, ownerReply(token))...)
	_, err := f.reply(t, token, forged)
	var rej Rejected
	if !errors.As(err, &rej) || len(f.sender.out) != 1 {
		t.Fatalf("want a refusal and nothing sent, got %v", err)
	}
}

// Every DKIM signature costs a DNS query, so a message with thousands of
// them must not cause thousands of lookups.
func TestManyDKIMSignaturesCauseFewLookups(t *testing.T) {
	var lookups int64
	lookup := func(string) ([]string, error) { atomic.AddInt64(&lookups, 1); return nil, errors.New("nx") }
	var h strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&h, "DKIM-Signature: v=1; a=rsa-sha256; d=d%d.attacker.example; s=s; h=from; bh=AAAA; b=AAAA\r\n", i)
	}
	raw := h.String() + "From: owner@gmail.example\r\nDate: Mon, 30 Nov 2026 08:00:00 +0000\r\n\r\nhi\r\n"
	if err := VerifyOwner([]byte(raw), "gmail.example", lookup); err == nil {
		t.Fatal("a message with 2000 signatures was accepted")
	}
	if lookups > 5 {
		t.Fatalf("one message caused %d DNS lookups", lookups)
	}
}

// A signature without t= is legal (RFC 6376 section 3.5) and is not refused
// for its age. One with an old t= is.
func TestASignatureWithoutATimeTagIsNotRefusedForItsAge(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	if signatureTooOld(&dkim.Verification{}, now) {
		t.Fatal("a signature without t= was refused for its age")
	}
	if !signatureTooOld(&dkim.Verification{Time: now.Add(-8 * 24 * time.Hour)}, now) {
		t.Fatal("an eight day old signature was accepted")
	}
	if signatureTooOld(&dkim.Verification{Time: now.Add(-time.Hour)}, now) {
		t.Fatal("an hour old signature was refused")
	}
}

// An owner reply with a Cc to a third person still goes out, whether the
// provider signed the Cc or not: the reply address is in the signed To.
func TestAnOwnerReplyWithACcToSomeoneElseStillGoesOut(t *testing.T) {
	for _, keys := range [][]string{
		{"From", "To", "Cc", "Subject", "Date", "Message-ID"},
		{"From", "To", "Subject", "Date", "Message-ID"},
	} {
		f := newFixture(t)
		token := f.forward(t)
		raw := strings.Replace(ownerReply(token), "Subject:", "Cc: Colleague <colleague@other.example>\r\nSubject:", 1)
		if res, err := f.reply(t, token, signWith(t, f, raw, keys)); err != nil || res != Replied {
			t.Fatalf("%v: got %v %v", keys, res, err)
		}
	}
}

// Customer mail is not owner-checked. A mail someone forwarded to support@,
// or one where support@ is in no header at all, is forwarded as usual.
func TestForwardedCustomerMailIsStillForwarded(t *testing.T) {
	cases := map[string]string{
		"forwarded to support": strings.NewReplacer(
			"Subject: Question about GlassVGL", "Subject: Fwd: Question about GlassVGL",
			"To: support@example.com", "To: Support <support@example.com>\r\nCc: Someone <someone@else.example>",
		).Replace(crlf(customerMail)),
		"support only in the envelope": strings.Replace(crlf(customerMail), "To: support@example.com", "To: Team <team@customer.example>", 1),
	}
	for name, raw := range cases {
		f := newFixture(t)
		if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(raw)); err != nil || res != Forwarded {
			t.Fatalf("%s: got %v %v", name, res, err)
		}
	}
}
