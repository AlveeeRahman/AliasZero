package relay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

const dmarcPass = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example; spf=pass smtp.mailfrom=customer.example; dmarc=pass header.from=customer.example\n"

const groupMail = `From: Jane Doe <jane@customer.example>
To: support@example.com, Bob <bob@customer.example>
Cc: Carol <carol@partner.example>, owner@gmail.example, sales@example.com, jane@customer.example
Subject: Question about GlassVGL
Date: Mon, 30 Nov 2026 07:00:00 +0000
Message-ID: <c1@customer.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello, does it work on ESP32?
`

func ccFixture(t *testing.T, on bool) *fixture {
	t.Helper()
	f := newFixture(t)
	f.relay.cfg.ReplyCc = on
	return f
}

func (f *fixture) forwardRaw(t *testing.T, raw string) string {
	t.Helper()
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(raw))); err != nil {
		t.Fatal(err)
	}
	return replyAddr.FindStringSubmatch(header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Reply-To"))[1]
}

func (f *fixture) ownerTo(t *testing.T, token string) []sent {
	t.Helper()
	before := len(f.sender.out)
	raw := strings.Replace(ownerReply(token), "<CAowner1@", fmt.Sprintf("<CAowner%d@", before+1), 1)
	res, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, raw))
	if err != nil || res != Replied {
		t.Fatalf("reply: %v %v", res, err)
	}
	return f.sender.out[before:]
}

func rcpts(s []sent) string {
	var out []string
	for _, x := range s {
		out = append(out, x.rcpt)
	}
	return strings.Join(out, " ")
}

func TestCcIsOffByDefault(t *testing.T) {
	f := ccFixture(t, false)
	token := f.forwardRaw(t, dmarcPass+groupMail)
	if v := header(t, f.sender.out[0].raw).Header.Get(ccHeader); v != "" {
		t.Fatalf("forward names %q", v)
	}
	if got := rcpts(f.ownerTo(t, token)); got != "jane@customer.example" {
		t.Fatalf("reply to %s", got)
	}
}

func TestReplyReachesTheCustomersCc(t *testing.T) {
	f := ccFixture(t, true)
	token := f.forwardRaw(t, dmarcPass+groupMail)
	if v := header(t, f.sender.out[0].raw).Header.Get(ccHeader); v != "bob@customer.example, carol@partner.example" {
		t.Fatalf("forward names %q", v)
	}
	out := f.ownerTo(t, token)
	if got := rcpts(out); got != "jane@customer.example bob@customer.example carol@partner.example" {
		t.Fatalf("reply to %s", got)
	}
	m := header(t, out[0].raw)
	if m.Header.Get("To") != `"Jane Doe" <jane@customer.example>` || m.Header.Get("Cc") != "<bob@customer.example>, <carol@partner.example>" {
		t.Fatalf("To %q Cc %q", m.Header.Get("To"), m.Header.Get("Cc"))
	}
	for _, leak := range []string{"owner@gmail.example", "sales@example.com"} {
		if strings.Contains(string(out[0].raw), leak) {
			t.Fatalf("reply carries %s", leak)
		}
	}

	// Carol answers the reply: the conversation goes on, and the owner sees
	// that Jane and Bob get the next reply too.
	carol := strings.NewReplacer("From: Jane Doe <jane@customer.example>", "From: Carol <carol@partner.example>",
		"Message-ID: <c1@customer.example>", "Message-ID: <c2@partner.example>\nIn-Reply-To: <c1@customer.example>").Replace(groupMail)
	carol = strings.Replace(carol, "dmarc=pass header.from=customer.example", "dmarc=pass header.from=partner.example", 1)
	if got := f.forwardRaw(t, dmarcPass+carol); got != token {
		t.Fatalf("Carol started a new conversation")
	}
	if v := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get(ccHeader); v != "jane@customer.example, bob@customer.example" {
		t.Fatalf("forward of Carol's mail names %q", v)
	}
	if got := rcpts(f.ownerTo(t, token)); got != "jane@customer.example bob@customer.example carol@partner.example" {
		t.Fatalf("second reply to %s", got)
	}
}

func TestCcNeedsAPassingDMARC(t *testing.T) {
	for _, ar := range []string{"", dmarcFail, "Authentication-Results: mx.evil.example; dmarc=pass\n"} {
		f := ccFixture(t, true)
		token := f.forwardRaw(t, ar+groupMail)
		if got := rcpts(f.ownerTo(t, token)); got != "jane@customer.example" {
			t.Fatalf("%q: reply to %s", ar, got)
		}
	}
	// Someone who was never on the conversation can't join it.
	f := ccFixture(t, true)
	token := f.forwardRaw(t, dmarcPass+groupMail)
	stranger := strings.NewReplacer("From: Jane Doe <jane@customer.example>", "From: Eve <eve@elsewhere.example>",
		"Message-ID: <c1@customer.example>", "Message-ID: <e1@elsewhere.example>\nIn-Reply-To: <c1@customer.example>").Replace(groupMail)
	if got := f.forwardRaw(t, stranger); got == token {
		t.Fatal("a stranger joined the conversation")
	}
}

func TestCcIsCappedAndSkipsStoppedAddresses(t *testing.T) {
	f := ccFixture(t, true)
	var cc []string
	for i := 0; i < 25; i++ {
		cc = append(cc, fmt.Sprintf("p%02d@team.example", i))
	}
	mail := strings.Replace(groupMail, "Cc: Carol <carol@partner.example>, owner@gmail.example, sales@example.com, jane@customer.example", "Cc: "+strings.Join(cc, ", "), 1)
	token := f.forwardRaw(t, dmarcPass+mail)
	if err := f.relay.store.Suppress(context.Background(), "p00@team.example", store.SuppressBounced); err != nil {
		t.Fatal(err)
	}
	out := f.ownerTo(t, token)
	got := rcpts(out)
	if len(out) != 19 || strings.Contains(got, "p00@") || strings.Contains(got, "p18@") || !strings.Contains(got, "p17@") {
		t.Fatalf("%d recipients: %s", len(out), got)
	}
}

// oneTransaction is a sender with SendTo, as smtpout has, refusing one
// address.
type oneTransaction struct {
	fakeSender
	calls  int
	refuse string
}

func (o *oneTransaction) SendTo(ctx context.Context, from string, rcpts []string, raw []byte) (map[string]error, error) {
	o.calls++
	refused := map[string]error{}
	for _, r := range rcpts {
		if r == o.refuse {
			refused[r] = errors.New("550 5.1.1 no such user")
			continue
		}
		_ = o.Send(ctx, from, r, raw)
	}
	return refused, nil
}

func TestAReplyIsOneSendAndARefusedCcDoesNotStopIt(t *testing.T) {
	f := ccFixture(t, true)
	o := &oneTransaction{refuse: "bob@customer.example"}
	f.relay.send = o
	f.sender = &o.fakeSender
	token := f.forwardRaw(t, dmarcPass+groupMail)
	before := o.calls
	out := f.ownerTo(t, token)
	if o.calls-before != 1 || rcpts(out) != "jane@customer.example carol@partner.example" {
		t.Fatalf("calls %d, sent to %s", o.calls-before, rcpts(out))
	}
	list, err := f.relay.store.ListFailures(context.Background(), 10)
	if err != nil || len(list) != 1 || list[0].Rcpt != "bob@customer.example" {
		t.Fatalf("failures %+v %v", list, err)
	}
}
