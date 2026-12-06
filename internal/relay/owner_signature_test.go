package relay

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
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

// The Date window is what stops a signed mail from being sent again, so a
// signature that leaves out Date or Message-ID is refused. Gmail, Proton,
// iCloud and Outlook all sign both.
func TestASignatureWithoutDateOrMessageIDIsRefused(t *testing.T) {
	for _, keys := range [][]string{
		{"From", "To", "Subject", "Message-ID"},
		{"From", "To", "Subject", "Date"},
		{"From", "To"},
	} {
		f := newFixture(t)
		token := f.forward(t)
		_, err := f.reply(t, token, signWith(t, f, ownerReply(token), keys))
		var rej Rejected
		if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "Date and Message-ID") || len(f.sender.out) != 1 {
			t.Fatalf("%v: want a refusal and nothing sent, got %v", keys, err)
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

// An owner reply with a Cc to a third person goes out when the provider
// signed the Cc. An unsigned Cc could have been added by anyone, so it is
// refused with a bounce that says what to do.
func TestAnOwnerReplyWithACcToSomeoneElseStillGoesOut(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	raw := strings.Replace(ownerReply(token), "Subject:", "Cc: Colleague <colleague@other.example>\r\nSubject:", 1)
	if res, err := f.reply(t, token, signWith(t, f, raw, []string{"From", "To", "Cc", "Subject", "Date", "Message-ID"})); err != nil || res != Replied {
		t.Fatalf("signed Cc: got %v %v", res, err)
	}
	g := newFixture(t)
	token = g.forward(t)
	raw = strings.Replace(ownerReply(token), "Subject:", "Cc: Colleague <colleague@other.example>\r\nSubject:", 1)
	_, err := g.reply(t, token, signWith(t, g, raw, []string{"From", "To", "Subject", "Date", "Message-ID"}))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "Cc header") || len(g.sender.out) != 1 {
		t.Fatalf("unsigned Cc: want a refusal and nothing sent, got %v", err)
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

// signNoTime signs raw like a provider that writes no t= tag, which
// go-msgauth's signer always adds: rsa-sha256, relaxed/relaxed, over keys,
// picking repeated names from the bottom up and skipping names that are
// listed but absent, as RFC 6376 section 5.4.2 allows.
func signNoTime(t *testing.T, f *fixture, raw string, keys []string) []byte {
	t.Helper()
	end := strings.Index(raw, "\r\n\r\n")
	head, body := raw[:end+2], raw[end+4:]
	ws := regexp.MustCompile(`[ \t]+`)
	// Relaxed body: squeeze spaces, drop trailing space and empty lines.
	lines := strings.Split(body, "\r\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(ws.ReplaceAllString(l, " "), " ")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	cb := ""
	if len(lines) > 0 {
		cb = strings.Join(lines, "\r\n") + "\r\n"
	}
	bh := sha256.Sum256([]byte(cb))
	relaxed := func(field string) string {
		k, v, _ := strings.Cut(field, ":")
		v = strings.ReplaceAll(v, "\r\n", "")
		return strings.ToLower(strings.TrimSpace(k)) + ":" + strings.TrimSpace(ws.ReplaceAllString(v, " "))
	}
	var fields []string
	for _, l := range strings.SplitAfter(head, "\r\n") {
		if l == "" {
			continue
		}
		if (l[0] == ' ' || l[0] == '\t') && len(fields) > 0 {
			fields[len(fields)-1] += l
		} else {
			fields = append(fields, l)
		}
	}
	used := map[int]bool{}
	var hashed strings.Builder
	for _, k := range keys {
		for i := len(fields) - 1; i >= 0; i-- {
			name, _, _ := strings.Cut(fields[i], ":")
			if !used[i] && strings.EqualFold(strings.TrimSpace(name), k) {
				used[i] = true
				hashed.WriteString(relaxed(fields[i]) + "\r\n")
				break
			}
		}
	}
	sig := "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=gmail.example; s=s1; h=" +
		strings.Join(keys, ":") + "; bh=" + base64.StdEncoding.EncodeToString(bh[:]) + "; b="
	hashed.WriteString(relaxed(sig))
	sum := sha256.Sum256([]byte(hashed.String()))
	b, err := f.key.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(sig + base64.StdEncoding.EncodeToString(b) + "\r\n" + raw)
}

// Header lists taken from real provider signatures, none with t=.
var (
	gmailKeys   = strings.Split("message-id:content-transfer-encoding:mime-version:user-agent:date:subject:to:from:from:to:cc:subject:date:message-id:reply-to", ":")
	protonKeys  = strings.Split("Date:To:From:Subject:Message-ID:Feedback-ID:From:To:Cc:Date:Subject:Reply-To:Feedback-ID:Message-ID:BIMI-Selector", ":")
	icloudKeys  = strings.Split("Content-Type:Mime-Version:Subject:From:Date:Message-Id:To:x-icloud-hme", ":")
	outlookKeys = strings.Split("From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck", ":")
)

// A test signature without t= verifies and has no time.
func TestTheTestSignerWritesNoTimeTag(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	signed := signNoTime(t, f, ownerReply(token), gmailKeys)
	v, err := verifyOwner(signed, "gmail.example", f.relay.cfg.LookupTXT)
	if err != nil || !v.Time.IsZero() {
		t.Fatalf("got %v, time %v", err, v)
	}
}

// Gmail and Proton list To and Cc twice, also with no Cc in the mail, so
// their replies pass and a Cc added on top breaks the signature.
func TestGmailAndProtonSignaturesPassAndAnAddedCcFails(t *testing.T) {
	for name, keys := range map[string][]string{"gmail": gmailKeys, "proton": protonKeys} {
		f := newFixture(t)
		token := f.forward(t)
		if res, err := f.reply(t, token, signNoTime(t, f, ownerReply(token), keys)); err != nil || res != Replied {
			t.Fatalf("%s: got %v %v", name, res, err)
		}
		g := newFixture(t)
		victim := StartAddress("reply+", "example.com", "victim@victim.example")
		forged := append([]byte("Cc: <"+victim+">\r\n"), signNoTime(t, g, ownerMailToSomeoneElse(), keys)...)
		var rej Rejected
		if _, err := g.relay.Handle(context.Background(), envFrom, victim, forged); !errors.As(err, &rej) || len(g.sender.out) != 0 {
			t.Fatalf("%s with an added Cc: want a refusal and nothing sent, got %v", name, err)
		}
	}
}

// iCloud signs To but not Cc. Its replies pass, and a Cc added on top is
// refused because the signature does not cover it.
func TestAnICloudSignaturePassesAndAnAddedCcIsRefused(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	if res, err := f.reply(t, token, signNoTime(t, f, ownerReply(token), icloudKeys)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	g := newFixture(t)
	victim := StartAddress("reply+", "example.com", "victim@victim.example")
	forged := append([]byte("Cc: <"+victim+">\r\n"), signNoTime(t, g, ownerMailToSomeoneElse(), icloudKeys)...)
	_, err := g.relay.Handle(context.Background(), envFrom, victim, forged)
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "Cc header") || len(g.sender.out) != 0 {
		t.Fatalf("added Cc: want a refusal and nothing sent, got %v", err)
	}
}

// Outlook.com and Microsoft 365 never sign To. Their replies are refused by
// default with a bounce that names the setting, and accepted when
// ALIASZERO_ALLOW_UNSIGNED_TO is on.
func TestAnOutlookSignatureNeedsTheUnsignedToSetting(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	_, err := f.reply(t, token, signNoTime(t, f, ownerReply(token), outlookKeys))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "ALIASZERO_ALLOW_UNSIGNED_TO") || len(f.sender.out) != 1 {
		t.Fatalf("default: want a refusal naming the setting, got %v", err)
	}
	g := newFixture(t)
	g.relay.cfg.AllowUnsignedTo = true
	token = g.forward(t)
	if res, err := g.reply(t, token, signNoTime(t, g, ownerReply(token), outlookKeys)); err != nil || res != Replied {
		t.Fatalf("with the setting: got %v %v", res, err)
	}
	// Even then the mail must name the address it arrived at.
	if _, err := g.relay.Handle(context.Background(), envFrom, "reply+new.victim=victim.example@example.com",
		signNoTime(t, g, ownerMailToSomeoneElse(), outlookKeys)); !errors.As(err, &rej) {
		t.Fatalf("with the setting, another address: want a refusal, got %v", err)
	}
}
