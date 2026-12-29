package relay

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"testing"
)

// providerBounce is a delivery status notification from the owner's mailbox
// provider, as it arrives at support@ when a forward bounces.
func providerBounce(n int) string {
	return crlf(fmt.Sprintf(`From: Mail Delivery Subsystem <mailer-daemon@gmail.example>
To: support@example.com
Subject: Delivery Status Notification (Failure)
Date: Mon, 30 Nov 2026 09:0%d:00 +0000
Message-ID: <dsn%d@mx.gmail.example>
Auto-Submitted: auto-replied
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="r"

--r
Content-Type: text/plain

Your message to owner@gmail.example could not be delivered: mailbox full.
--r
Content-Type: message/delivery-status

Reporting-MTA: dns; mx.gmail.example

Final-Recipient: rfc822; owner@gmail.example
Action: failed
Status: 5.2.2
--r--
`, n, n))
}

// A bounce forwarded with our own sender would bounce back to support@ and
// be forwarded again. Bounces and read receipts are dropped, with no bounce
// of their own.
func TestBouncesAndReadReceiptsAreDroppedWithoutAForward(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	check := func(name, from string, raw []byte) {
		t.Helper()
		res, err := f.relay.Handle(ctx, from, "support@example.com", raw)
		if err != nil || res != Dropped {
			t.Errorf("%s: got %v %v, want dropped", name, res, err)
		}
	}
	for i := 1; i <= 3; i++ {
		check(fmt.Sprintf("bounce %d", i), envFrom, []byte(providerBounce(i)))
	}
	plain := strings.Replace(crlf(customerMail), "<c1@customer.example>", "<n1@customer.example>", 1)
	// Mail that is no report but comes from a null sender or a mailer
	// daemon is refused during the SMTP session, so nothing is lost without
	// a word and no bounce is sent: the sending server tells its sender.
	refuse := func(name, from string, raw []byte) {
		t.Helper()
		res, err := f.relay.Handle(ctx, from, "support@example.com", raw)
		var rej Rejected
		if !errors.As(err, &rej) {
			t.Errorf("%s: got %v %v, want refused", name, res, err)
		}
	}
	refuse("empty envelope sender", "", []byte(plain))
	refuse("null envelope sender", "<>", []byte(plain))
	refuse("mailer-daemon From", envFrom, []byte(strings.Replace(plain, "Jane Doe <jane@customer.example>", "<MAILER-DAEMON@customer.example>", 1)))
	refuse("postmaster From", envFrom, []byte(strings.Replace(plain, "Jane Doe <jane@customer.example>", "<postmaster@customer.example>", 1)))
	refuse("quoted postmaster From", envFrom, []byte(strings.Replace(plain, "Jane Doe <jane@customer.example>", `<"Postmaster"@customer.example>`, 1)))
	// A loop from our own domain is still dropped quietly, null sender or
	// not: a refusal would only make one more mail.
	check("null-sender loop from our domain", "<>", []byte(strings.Replace(plain, "Jane Doe <jane@customer.example>", "<support@example.com>", 1)))
	// A report from a null sender that names no conversation is still
	// dropped: there is nobody to tell.
	check("null-sender report", "<>", []byte(providerBounce(4)))
	receipt := strings.Replace(plain, "Content-Type: text/plain; charset=utf-8", `Content-Type: multipart/report; report-type=disposition-notification; boundary="r"`, 1)
	check("read receipt", envFrom, []byte(receipt))
	if len(f.sender.out) != 0 {
		t.Fatalf("%d messages went out", len(f.sender.out))
	}
}

// Other automatic customer mail is real support mail and must not be lost.
func TestAnAutoSubmittedCustomerMailIsStillForwarded(t *testing.T) {
	f := newFixture(t)
	raw := strings.Replace(crlf(customerMail), "MIME-Version", "Auto-Submitted: auto-generated\r\nPrecedence: bulk\r\nMIME-Version", 1)
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(raw)); err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
}

// A 5xx from the SMTP provider is permanent: the sender gets a bounce
// instead of retrying the same mail for days. A 4xx or a network error stays
// temporary.
func TestAPermanentProviderRefusalBouncesTheSender(t *testing.T) {
	refusal := fmt.Errorf("smtp rcpt: %w", &textproto.Error{Code: 550, Msg: "5.1.1 <owner@gmail.example> mailbox does not exist"})

	// The owner's reply.
	f := newFixture(t)
	token := f.forward(t)
	f.sender.err = refusal
	_, err := f.reply(t, token, f.sign(t, ownerReply(token)))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "550") || strings.Contains(rej.Reason, "owner@gmail.example") {
		t.Fatalf("reply: want a rejection with the masked reason, got %v", err)
	}

	// A start.
	to := StartAddress("reply+", "example.com", "dan@dan.example")
	if _, err := f.relay.Handle(context.Background(), envFrom, to, f.sign(t, ownerStartMail(to))); !errors.As(err, &rej) {
		t.Fatalf("start: want a rejection, got %v", err)
	}

	// A customer's forward. The customer's bounce must not name the
	// owner's mailbox or its domain.
	g := newFixture(t)
	g.sender.err = refusal
	_, err = g.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail)))
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "550 5.1.1") || strings.Contains(rej.Reason, "gmail") {
		t.Fatalf("forward: want a rejection with only the status codes, got %v", err)
	}

	// Temporary failures.
	for _, e := range []error{
		fmt.Errorf("smtp rcpt: %w", &textproto.Error{Code: 451, Msg: "4.3.0 try later"}),
		errors.New("smtp dial: connection refused"),
	} {
		h := newFixture(t)
		h.sender.err = e
		_, err := h.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail)))
		if err == nil || errors.As(err, &rej) {
			t.Fatalf("%v: want a temporary error, got %v", e, err)
		}
	}
}

// During a provider outage the sending server retries the same message.
// Those retries must not use up the customer's hourly limit.
func TestRetriesOfOneMessageDoNotUseUpTheHourlyLimit(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 5
	f.sender.err = errors.New("smtp dial: connection refused")
	raw := []byte(crlf(customerMail))
	for i := 0; i < 6; i++ {
		_, _ = f.relay.Handle(context.Background(), envFrom, "support@example.com", raw)
	}
	f.sender.err = nil
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil || res != Forwarded {
		t.Fatalf("the delivery after the outage was not forwarded: %v %v", res, err)
	}
}

// A redelivered customer message without a Message-ID is forwarded once.
func TestARedeliveryWithoutMessageIDIsForwardedOnce(t *testing.T) {
	f := newFixture(t)
	raw := []byte(strings.Replace(crlf(customerMail), "Message-ID: <c1@customer.example>\r\n", "", 1))
	for i := 0; i < 2; i++ {
		if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("the same message was forwarded %d times", len(f.sender.out))
	}
}

// Cloudflare hands the Worker one owner mail once for each envelope
// recipient. With two start addresses both customers must get it, and a
// retry to either must not send it again.
func TestOneOwnerMailToTwoStartAddressesReachesBoth(t *testing.T) {
	f := newFixture(t)
	a := StartAddress("reply+", "example.com", "a@a.example")
	b := StartAddress("reply+", "example.com", "b@b.example")
	raw := strings.Replace(ownerStartMail(a), "To: Dan <"+a+">", "To: <"+a+">, <"+b+">", 1)
	signed := f.sign(t, raw)
	for _, rcpt := range []string{a, b, a, b} {
		if res, err := f.relay.Handle(context.Background(), envFrom, rcpt, signed); err != nil || res != Replied {
			t.Fatalf("%s: got %v %v", rcpt, res, err)
		}
	}
	if len(f.sender.out) != 2 || f.sender.out[0].rcpt != "a@a.example" || f.sender.out[1].rcpt != "b@b.example" {
		var got []string
		for _, s := range f.sender.out {
			got = append(got, s.rcpt)
		}
		t.Fatalf("want one send to each customer, got %v", got)
	}
}

// Strangers' mail and the owner's replies share one daily total, but
// forwards stop short of it, so strangers can't use up the owner's ability
// to answer.
func TestStrangersCannotUseUpTheOwnersDailyReplies(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DailySendLimit = 5
	token := f.forward(t)
	for i := 0; i < 10; i++ {
		m := strings.Replace(crlf(customerMail), "<c1@customer.example>", fmt.Sprintf("<s%d@spam.example>", i), 1)
		m = strings.Replace(m, "Jane Doe <jane@customer.example>", fmt.Sprintf("<x%d@spam.example>", i), 1)
		_, _ = f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(m))
	}
	if res, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil || res != Replied {
		t.Fatalf("the owner's reply was refused after strangers used the forward cap: %v %v", res, err)
	}
	// The owner's sends still stop at the shared total.
	g := newFixture(t)
	g.relay.cfg.DailySendLimit = 2 // the forward and one reply
	token = g.forward(t)
	if _, err := g.reply(t, token, g.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	second := strings.Replace(ownerReply(token), "<CAowner1@mail.gmail.example>", "<CAowner2@mail.gmail.example>", 1)
	if _, err := g.reply(t, token, g.sign(t, second)); !errors.Is(err, ErrQuota) {
		t.Fatalf("second reply over a cap of 2: want ErrQuota, got %v", err)
	}
}

// Older auto-responders mark their mail with Precedence or X-Autoreply
// instead of Auto-Submitted.
func TestAnOwnerAutoReplyMarkedByPrecedenceIsNotSent(t *testing.T) {
	for _, h := range []string{"Precedence: bulk", "Precedence: junk", "Precedence: list", "X-Autoreply: yes", "X-Autorespond: on"} {
		f := newFixture(t)
		token := f.forward(t)
		raw := strings.Replace(ownerReply(token), "X-Mailer: Personal Mail App\r\n", h+"\r\n", 1)
		if res, err := f.reply(t, token, f.sign(t, raw)); err != nil || res != Dropped || len(f.sender.out) != 1 {
			t.Fatalf("%s: got %v %v with %d sends", h, res, err, len(f.sender.out))
		}
	}
}

// A start mail keeps only ids the customer can know. An id the owner's
// provider made is dropped, also when it is not on the owner's mailbox
// domain, and an id of an earlier start is replaced by the id the customer
// saw.
func TestAStartMailDropsIdsTheCustomerNeverSaw(t *testing.T) {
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
		"References: <d0@dan.example> <CAold@mail.gmail.example> <d1@dan.example>", "References: <d0@dan.example> <CAolder@mail.workspace-provider.example> <CAfirst@mail.workspace-provider.example>",
	).Replace(ownerStartMail(to))
	if _, err := f.relay.Handle(context.Background(), envFrom, to, f.sign(t, second)); err != nil {
		t.Fatal(err)
	}
	m := header(t, f.sender.out[len(f.sender.out)-1].raw)
	if got := m.Header.Get("In-Reply-To"); got != outID1 {
		t.Fatalf("In-Reply-To %q, want the first start's id %s", got, outID1)
	}
	if got, want := m.Header.Get("References"), "<d0@dan.example> "+outID1; got != want {
		t.Fatalf("References %q, want %q", got, want)
	}
}

// Gmail asks for a valid Message-ID on every message. A customer's id too
// long to write gets a fresh one in the forward, not none.
func TestAForwardAlwaysHasAMessageID(t *testing.T) {
	f := newFixture(t)
	long := "<" + strings.Repeat("x", 950) + "@customer.example>"
	raw := []byte(strings.Replace(crlf(customerMail), "<c1@customer.example>", long, 1))
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("got %d sends", len(f.sender.out))
	}
	out := string(f.sender.out[0].raw)
	i := strings.Index(out, "\r\nMessage-ID: <")
	if i < 0 || strings.Contains(out, strings.Repeat("x", 950)) {
		t.Fatalf("the forward has no usable Message-ID:\n%.600s", out)
	}
}
