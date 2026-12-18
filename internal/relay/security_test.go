package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

func (f *fixture) reply(t *testing.T, token string, raw []byte) (Result, error) {
	t.Helper()
	return f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", raw)
}

// A stranger with a real Gmail account signs a message whose bottom From is
// their own address and puts a second From with the owner's address on top.
// DKIM verifies the bottom one, the owner check used to read the top one.
func TestASecondFromHeaderCannotImpersonateTheOwner(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	stranger := strings.Replace(ownerReply(token), "From: Owner Name <owner@gmail.example>", "From: Mallory <mallory@gmail.example>", 1)
	signed := f.sign(t, stranger)
	attack := append([]byte("From: Owner Name <owner@gmail.example>\r\n"), signed...)
	res, err := f.reply(t, token, attack)
	var rej Rejected
	if !errors.As(err, &rej) || res != "" {
		t.Fatalf("want rejection, got %v %v", res, err)
	}
	if !strings.Contains(rej.Reason, "exactly one From") {
		t.Fatalf("reason %q", rej.Reason)
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("a message went out: %d sends", len(f.sender.out))
	}
}

func TestAReplayedReplyIsNotSentTwice(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	raw := f.sign(t, ownerReply(token))
	for i := 0; i < 3; i++ {
		if res, err := f.reply(t, token, raw); err != nil || res != Replied {
			t.Fatalf("try %d: %v %v", i, res, err)
		}
	}
	if len(f.sender.out) != 2 {
		t.Fatalf("want 1 forward and 1 reply, got %d sends", len(f.sender.out))
	}
}

func TestADuplicateCustomerDeliveryIsForwardedOnce(t *testing.T) {
	f := newFixture(t)
	f.forward(t)
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail)))
	if err != nil || res != Dropped {
		t.Fatalf("got %v %v", res, err)
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("sends %d", len(f.sender.out))
	}
}

func TestAClosedConversationRefusesRepliesAndStartsFreshForTheCustomer(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	th, err := f.relay.store.Thread(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.store.SetStatus(context.Background(), th.ID, store.StatusRevoked); err != nil {
		t.Fatal(err)
	}
	_, err = f.reply(t, token, f.sign(t, ownerReply(token)))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "closed") {
		t.Fatalf("want closed rejection, got %v", err)
	}
	followUp := strings.Replace(crlf(customerMail), "Message-ID: <c1@customer.example>", "Message-ID: <c2@customer.example>\r\nIn-Reply-To: <c1@customer.example>", 1)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(followUp)); err != nil {
		t.Fatal(err)
	}
	newToken := replyAddr.FindStringSubmatch(header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Reply-To"))[1]
	if newToken == token {
		t.Fatal("follow-up joined the closed conversation")
	}
}

func TestCustomerRateLimitAndDailyCap(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 2
	send := func(id string) error {
		m := strings.Replace(crlf(customerMail), "<c1@customer.example>", "<"+id+"@customer.example>", 1)
		_, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(m))
		return err
	}
	if err := send("a"); err != nil {
		t.Fatal(err)
	}
	if err := send("b"); err != nil {
		t.Fatal(err)
	}
	// The hourly limit is temporary, so the sending server tries again.
	if err := send("c"); !errors.Is(err, ErrBusy) {
		t.Fatalf("third message in an hour: want ErrBusy, got %v", err)
	}

	g := newFixture(t)
	g.relay.cfg.DailySendLimit = 1
	g.forward(t)
	m := strings.Replace(crlf(customerMail), "<c1@customer.example>", "<other@customer.example>", 1)
	if _, err := g.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(m)); !errors.Is(err, ErrQuota) {
		t.Fatalf("want ErrQuota, got %v", err)
	}
}

func outlookReply(token, body, cte string) string {
	return crlf(`From: Owner Name <owner@gmail.example>
To: Jane Doe <reply+` + token + `@example.com>
Subject: Re: Question about GlassVGL
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <CAowner2@mail.gmail.example>
In-Reply-To: <c1@customer.example>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b2"

--b2
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: ` + cte + `

` + body + `
--b2
Content-Type: text/html; charset=utf-8

<p>Thanks</p><p>From: Owner &lt;<a href="mailto:owner%40gmail.example">owner&#64;gmail.example</a>&gt;</p>
--b2--
`)
}

func sentBody(f *fixture) []byte {
	raw := f.sender.out[len(f.sender.out)-1].raw
	return raw[bytes.Index(raw, []byte("\r\n\r\n")):]
}

func TestTheOwnersAddressIsRemovedFromQuotesAndSignatures(t *testing.T) {
	for _, tc := range []struct{ name, cte, body string }{
		{"plain", "7bit", "Thanks!\nFrom: Owner <owner@gmail.example>\nSent: Monday\nCall me: OWNER@gmail.example."},
		{"quoted-printable", "quoted-printable", "Thanks!=0AFrom: Owner <own=\ner@gmail.example>"},
		{"base64", "base64", base64.StdEncoding.EncodeToString([]byte("Thanks!\nFrom: Owner <owner@gmail.example>"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			token := f.forward(t)
			if _, err := f.reply(t, token, f.sign(t, outlookReply(token, tc.body, tc.cte))); err != nil {
				t.Fatal(err)
			}
			body := sentBody(f)
			if tc.cte == "base64" {
				part := body[bytes.Index(body, []byte("base64\r\n\r\n"))+10:]
				dec, _ := base64.StdEncoding.DecodeString(string(stripSpace(part[:bytes.Index(part, []byte("--b2"))])))
				body = append(body, dec...)
			}
			low := strings.ToLower(string(body))
			for _, leak := range []string{"owner@gmail.example", "owner%40gmail.example", "owner&#64;gmail.example", "own=\r\ner@gmail"} {
				if strings.Contains(low, leak) {
					t.Fatalf("%s still in body:\n%s", leak, body)
				}
			}
			if !strings.Contains(low, "support@example.com") {
				t.Fatalf("support address missing:\n%s", body)
			}
		})
	}
}

func TestTheScrubberLeavesLookAlikeAddressesAlone(t *testing.T) {
	s := newScrubber([]string{"bob@example.com"}, "support@x.dev")
	in := "jimbob@example.com bob@example.com.evil.net bob@example.com, (bob@example.com)."
	got := string(s.text([]byte(in)))
	want := "jimbob@example.com bob@example.com.evil.net support@x.dev, (support@x.dev)."
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestLeakPolicyBlockAndSignedParts(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.LeakPolicy = LeakBlock
	token := f.forward(t)
	_, err := f.reply(t, token, f.sign(t, outlookReply(token, "From: owner@gmail.example", "7bit")))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "private address") {
		t.Fatalf("block policy: %v", err)
	}

	g := newFixture(t)
	token = g.forward(t)
	signed := strings.Replace(ownerReply(token), `multipart/alternative; boundary="b1"`, `multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="b1"`, 1)
	signed = strings.Replace(signed, "Yes, it runs on ESP32-S3.", "Yes. Owner <owner@gmail.example>", 1)
	// A signed reply is unwrapped first, so the block policy sees its text.
	g.relay.cfg.LeakPolicy = LeakBlock
	_, err = g.reply(t, token, g.sign(t, signed))
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "private address") {
		t.Fatalf("signed part: %v", err)
	}
}

func TestLogsNeverHoldTokensOrCustomerAddresses(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.relay.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	token := f.forward(t)
	_, _ = f.reply(t, token, f.sign(t, ownerReply(token)))
	_, _ = f.reply(t, token, []byte(ownerReply(token))) // unsigned, refused and logged
	logs := buf.String()
	for _, secret := range []string{token, "jane@customer.example", "owner@gmail.example"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("log holds %q:\n%s", secret, logs)
		}
	}
}

// A signed reply captured from one conversation must not be accepted at
// another conversation's reply address.
func TestASignedReplyCannotBeMovedToAnotherConversation(t *testing.T) {
	f := newFixture(t)
	tokenA := f.forward(t)
	bob := strings.ReplaceAll(strings.ReplaceAll(crlf(customerMail), "Jane Doe <jane@customer.example>", "Bob <bob@other.example>"), "<c1@customer.example>", "<b1@other.example>")
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(bob)); err != nil {
		t.Fatal(err)
	}
	tokenB := replyAddr.FindStringSubmatch(header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Reply-To"))[1]
	if tokenA == tokenB {
		t.Fatal("two customers got one conversation")
	}
	signedForA := f.sign(t, ownerReply(tokenA))
	sent := toCustomers(f, "owner@gmail.example")
	_, err := f.reply(t, tokenB, signedForA)
	var rej Rejected
	if !errors.As(err, &rej) || toCustomers(f, "owner@gmail.example") != sent {
		t.Fatalf("a reply signed for one conversation went out in another: %v", err)
	}
}

func TestAnOldOrFutureDatedReplyIsRefused(t *testing.T) {
	for name, date := range map[string]string{
		"two weeks old": "Mon, 16 Nov 2026 08:00:00 +0000",
		"next week":     "Mon, 07 Dec 2026 08:00:00 +0000",
		"no valid date": "yesterday",
	} {
		f := newFixture(t)
		token := f.forward(t)
		raw := f.sign(t, strings.Replace(ownerReply(token), "Mon, 30 Nov 2026 08:00:00 +0000", date, 1))
		_, err := f.reply(t, token, raw)
		var rej Rejected
		if !errors.As(err, &rej) {
			t.Fatalf("%s: got %v, want a refusal", name, err)
		}
	}
}

// Go's header reader stops at a line with no colon and returns what it read
// above it, while the DKIM check reads every line. A stranger could put the
// owner's From above a broken line and their own signed headers below it.
func TestABrokenHeaderLineCannotHideTheSignedHeaders(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	stranger := strings.Replace(ownerReply(token), "From: Owner Name <owner@gmail.example>", "From: Mallory <mallory@gmail.example>", 1)
	signed := f.sign(t, stranger)
	top := "From: Owner Name <owner@gmail.example>\r\nTo: reply+" + token + "@example.com\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\nMessage-ID: <fresh@gmail.example>\r\nno colon here\r\n"
	res, err := f.reply(t, token, append([]byte(top), signed...))
	var rej Rejected
	if !errors.As(err, &rej) || res != "" {
		t.Fatalf("want rejection, got %v %v", res, err)
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("a message went out: %d sends", len(f.sender.out))
	}
}

// DKIM verifies the bottom copy of each signed header. An extra To, Date or
// Message-ID added on top of a captured reply must not steer the checks that
// read the top copy.
func TestExtraCopiesOfSignedHeadersAreRefused(t *testing.T) {
	for _, extra := range []string{"To", "Date", "Message-ID", "Cc", "Subject", "In-Reply-To", "References", "Reply-To", "Sender"} {
		f := newFixture(t)
		token := f.forward(t)
		raw := f.sign(t, ownerReply(token))
		var line string
		switch extra {
		case "Date":
			line = "Date: Mon, 30 Nov 2026 09:30:00 +0000"
		case "Message-ID", "In-Reply-To", "References":
			line = extra + ": <new@gmail.example>"
		case "Subject":
			line = "Subject: something else"
		default:
			line = extra + ": someone@else.example"
		}
		attack := raw
		if extra == "Reply-To" || extra == "Sender" || extra == "Cc" {
			// Once is fine for these, so add two copies.
			attack = append([]byte(line+"\r\n"), raw...)
		}
		attack = append([]byte(line+"\r\n"), attack...)
		_, err := f.reply(t, token, attack)
		var rej Rejected
		if !errors.As(err, &rej) || len(f.sender.out) != 1 {
			t.Fatalf("%s: got %v, want a refusal and nothing sent", extra, err)
		}
	}
}

// The new checks leave a normal signed reply alone.
func TestANormalReplyStillGoesOut(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	if res, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
}
