package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/mail"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
	"github.com/emersion/go-msgauth/dkim"
)

type sent struct {
	from, rcpt string
	raw        []byte
}

type fakeSender struct {
	mu  sync.Mutex
	out []sent
	err error // when set, Send fails with it and sends nothing
}

func (f *fakeSender) Send(_ context.Context, from, rcpt string, raw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.out = append(f.out, sent{from, rcpt, append([]byte(nil), raw...)})
	return nil
}

type fixture struct {
	relay  *Relay
	sender *fakeSender
	key    *rsa.PrivateKey
	// domain and selector are where the owner's provider publishes its
	// DKIM key, and cnames is the test DNS for selector records.
	domain, selector string
	cnames           map[string]string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureAt(t, "owner@gmail.example", "gmail.example", "s1")
}

// newFixtureAt is newFixture for an owner whose provider signs with
// d=domain and s=selector.
func newFixtureAt(t *testing.T, owner, domain, selector string) *fixture {
	t.Helper()
	dataKey, _ := seal.ParseKey(seal.NewKeyHex())
	sl, err := seal.New(dataKey)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "r.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	record := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
	lookup := func(name string) ([]string, error) {
		if name == selector+"._domainkey."+domain {
			return []string{record}, nil
		}
		return nil, errors.New("no such record")
	}
	f := &fixture{key: key, domain: domain, selector: selector, cnames: map[string]string{}}
	cname := func(name string) (string, error) {
		if c, ok := f.cnames[name]; ok {
			return c, nil
		}
		return "", errors.New("no such record")
	}
	alias, _ := mail.ParseAddress("Example Support <support@example.com>")
	snd := &fakeSender{}
	r := New(Config{
		Domain:      "example.com",
		Aliases:     []*mail.Address{alias},
		Owners:      []string{owner},
		ForwardTo:   owner,
		ReplyPrefix: "reply+",
		RequireDKIM: true,
		LookupTXT:   lookup,
		LookupCNAME: cname,
	}, st, snd, nil)
	r.now = func() time.Time { return time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) }
	f.relay, f.sender = r, snd
	return f
}

func (f *fixture) sign(t *testing.T, raw string) []byte {
	t.Helper()
	var b bytes.Buffer
	err := dkim.Sign(&b, strings.NewReader(raw), &dkim.SignOptions{
		Domain: f.domain, Selector: f.selector, Signer: f.key,
		HeaderKeys: []string{"From", "To", "Subject", "Date", "Message-ID", "In-Reply-To", "References"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// envFrom is the envelope sender the tests post with.
const envFrom = "bounces@sender.example"

func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

const customerMail = `From: Jane Doe <jane@customer.example>
To: support@example.com
Subject: Question about GlassVGL
Date: Mon, 30 Nov 2026 07:00:00 +0000
Message-ID: <c1@customer.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello, does it work on ESP32?
`

var replyAddr = regexp.MustCompile(`reply\+([a-z2-7]{20})@example\.com`)

func header(t *testing.T, raw []byte) *Message {
	t.Helper()
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCustomerMailIsForwardedWithAReplyAddress(t *testing.T) {
	f := newFixture(t)
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail)))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("sent %d", len(f.sender.out))
	}
	s := f.sender.out[0]
	if s.rcpt != "owner@gmail.example" || s.from != "support@example.com" {
		t.Fatalf("envelope %s -> %s", s.from, s.rcpt)
	}
	m := header(t, s.raw)
	// From and Reply-To are both the conversation's reply address, so any
	// way of answering (Reply, Reply all, a client that ignores Reply-To)
	// goes back through the relay and never straight to the customer.
	for _, h := range []string{"From", "Reply-To"} {
		v := m.Header.Get(h)
		if !strings.Contains(v, "Jane Doe (jane@customer.example) via Example Support") || !replyAddr.MatchString(v) {
			t.Fatalf("%s %q", h, v)
		}
		a, err := mail.ParseAddress(v)
		if err != nil || !replyAddr.MatchString(a.Address) {
			t.Fatalf("%s does not send answers to the relay: %q", h, v)
		}
	}
	if replyAddr.FindString(m.Header.Get("From")) != replyAddr.FindString(m.Header.Get("Reply-To")) {
		t.Fatalf("From and Reply-To name different conversations")
	}
	if m.Header.Get("Message-Id") != "<c1@customer.example>" {
		t.Fatalf("Message-ID %q", m.Header.Get("Message-Id"))
	}
	if m.Header.Get("X-AliasZero-From") != "jane@customer.example" {
		t.Fatalf("X-AliasZero-From %q", m.Header.Get("X-AliasZero-From"))
	}
	if !bytes.HasSuffix(s.raw, []byte("Hello, does it work on ESP32?\r\n")) {
		t.Fatalf("body changed: %q", s.raw)
	}
}

func (f *fixture) forward(t *testing.T) string {
	t.Helper()
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail))); err != nil {
		t.Fatal(err)
	}
	return replyAddr.FindStringSubmatch(header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Reply-To"))[1]
}

func ownerReply(token string) string {
	return crlf(`From: Owner Name <owner@gmail.example>
To: Jane Doe <reply+` + token + `@example.com>
Subject: Re: Question about GlassVGL
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <CAowner1@mail.gmail.example>
In-Reply-To: <c1@customer.example>
References: <c1@customer.example>
X-Mailer: Personal Mail App
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b1"

--b1
Content-Type: text/plain; charset=utf-8

Yes, it runs on ESP32-S3.

On Mon, Jane Doe via Example Support <support@example.com> wrote:
> Hello, does it work on ESP32?
--b1--
`)
}

func TestOwnerReplyGoesOutAsSupportInTheSameThread(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	raw := f.sign(t, ownerReply(token))
	res, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", raw)
	if err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "jane@customer.example" || s.from != "support@example.com" {
		t.Fatalf("envelope %s -> %s", s.from, s.rcpt)
	}
	m := header(t, s.raw)
	if got := m.Header.Get("From"); got != `"Example Support" <support@example.com>` {
		t.Fatalf("From %q", got)
	}
	if m.Header.Get("In-Reply-To") != "<c1@customer.example>" || m.Header.Get("References") != "<c1@customer.example>" {
		t.Fatalf("threading %q %q", m.Header.Get("In-Reply-To"), m.Header.Get("References"))
	}
	if m.Header.Get("Reply-To") != "" {
		t.Fatalf("Reply-To should be absent so answers go to From, got %q", m.Header.Get("Reply-To"))
	}
	head := string(s.raw[:bytes.Index(s.raw, []byte("\r\n\r\n"))])
	for _, leak := range []string{"owner@gmail.example", "Owner Name", "gmail.example", "DKIM-Signature", "X-Mailer", "reply+"} {
		if strings.Contains(head, leak) {
			t.Fatalf("header leaks %q:\n%s", leak, head)
		}
	}
	if !strings.Contains(m.Header.Get("Content-Type"), `boundary="b1"`) || !bytes.Contains(s.raw, []byte("Yes, it runs on ESP32-S3.")) {
		t.Fatalf("body or MIME type lost")
	}
}

func TestCustomerFollowUpJoinsTheSameConversation(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	if _, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	outID := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Message-Id")
	follow := crlf(`From: Jane Doe <jane@customer.example>
To: support@example.com
Subject: Re: Question about GlassVGL
Date: Mon, 30 Nov 2026 09:00:00 +0000
Message-ID: <c2@customer.example>
In-Reply-To: ` + outID + `
References: <c1@customer.example> ` + outID + `
Content-Type: text/plain

Thanks!
`)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(follow)); err != nil {
		t.Fatal(err)
	}
	fwd := header(t, f.sender.out[len(f.sender.out)-1].raw)
	if got := replyAddr.FindStringSubmatch(fwd.Header.Get("Reply-To")); got == nil || got[1] != token {
		t.Fatalf("follow-up started a new conversation: %q", fwd.Header.Get("Reply-To"))
	}
	// The owner's app refers to its own first reply by the id it gave it.
	second := strings.Replace(ownerReply(token), "Message-ID: <CAowner1@mail.gmail.example>", "Message-ID: <CAowner2@mail.gmail.example>", 1)
	second = strings.Replace(second, "In-Reply-To: <c1@customer.example>", "In-Reply-To: <c2@customer.example>", 1)
	second = strings.Replace(second, "References: <c1@customer.example>", "References: <c1@customer.example> <CAowner1@mail.gmail.example> <c2@customer.example>", 1)
	if _, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, second)); err != nil {
		t.Fatal(err)
	}
	m := header(t, f.sender.out[len(f.sender.out)-1].raw)
	if want := "<c1@customer.example> " + outID + " <c2@customer.example>"; m.Header.Get("References") != want {
		t.Fatalf("References %q, want %q", m.Header.Get("References"), want)
	}
	if m.Header.Get("In-Reply-To") != "<c2@customer.example>" {
		t.Fatalf("In-Reply-To %q", m.Header.Get("In-Reply-To"))
	}
}

func TestRepliesThatAreNotProvablyFromTheOwnerAreRefused(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	cases := map[string][]byte{
		"no signature":         []byte(ownerReply(token)),
		"stranger":             f.sign(t, strings.Replace(ownerReply(token), "owner@gmail.example", "mallory@gmail.example", 1)),
		"edited after signing": bytes.Replace(f.sign(t, ownerReply(token)), []byte("Re: Question"), []byte("Re: Changed"), 1),
	}
	for name, raw := range cases {
		n := len(f.sender.out)
		_, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", raw)
		var rej Rejected
		if !errors.As(err, &rej) {
			t.Errorf("%s: want rejection, got %v", name, err)
		}
		if len(f.sender.out) != n {
			t.Errorf("%s: a message was sent", name)
		}
	}
}

func TestUnknownAddressesAndTokensAreRejected(t *testing.T) {
	f := newFixture(t)
	for _, rcpt := range []string{"sales@example.com", "support@other.example", "reply+aaaaaaaaaaaaaaaaaaaa@example.com"} {
		var rej Rejected
		if _, err := f.relay.Handle(context.Background(), envFrom, rcpt, []byte(crlf(customerMail))); !errors.As(err, &rej) {
			t.Errorf("%s: want rejection, got %v", rcpt, err)
		}
	}
}

func TestMailFromOurOwnDomainIsDroppedAsALoop(t *testing.T) {
	f := newFixture(t)
	loop := strings.Replace(customerMail, "Jane Doe <jane@customer.example>", "Support <support@example.com>", 1)
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(loop)))
	if err != nil || res != Dropped || len(f.sender.out) != 0 {
		t.Fatalf("got %v %v, sent %d", res, err, len(f.sender.out))
	}
}

// A website's own form mailer (WordPress's wordpress@, a shop's sender
// address) writes From our domain with the visitor in Reply-To. That is real
// support mail and must reach the owner, with replies going to the visitor.
func TestSiteFormMailFromOurDomainIsForwarded(t *testing.T) {
	f := newFixture(t)
	site := strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>",
		"From: WordPress <wordpress@example.com>\nReply-To: Jane Doe <jane@customer.example>", 1)
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(site)))
	if err != nil || res != Forwarded || len(f.sender.out) != 1 {
		t.Fatalf("got %v %v, sent %d", res, err, len(f.sender.out))
	}
	out := header(t, f.sender.out[0].raw)
	if got := out.Header.Get("X-AliasZero-From"); got != "jane@customer.example" {
		t.Fatalf("forward names %q as the customer, want the Reply-To visitor", got)
	}
	if !replyAddr.MatchString(out.Header.Get("Reply-To")) {
		t.Fatalf("forward Reply-To is not a reply address: %q", out.Header.Get("Reply-To"))
	}
}

// Without an outside Reply-To, or when it looks like the relay's own mail,
// mail From our domain is still a loop.
func TestOwnDomainMailWithoutAVisitorIsStillALoop(t *testing.T) {
	cases := map[string]string{
		"no Reply-To":          "From: WordPress <wordpress@example.com>",
		"Reply-To our domain":  "From: WordPress <wordpress@example.com>\nReply-To: <info@example.com>",
		"from the alias":       "From: Support <support@example.com>\nReply-To: <jane@customer.example>",
		"from a reply address": "From: <reply+abcdefghijklmnopqrst@example.com>\nReply-To: <jane@customer.example>",
		"a forward came back":  "From: WordPress <wordpress@example.com>\nReply-To: <jane@customer.example>\nX-AliasZero-To: support@example.com",
	}
	for name, head := range cases {
		f := newFixture(t)
		m := strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>", head, 1)
		res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(m)))
		if err != nil || res != Dropped || len(f.sender.out) != 0 {
			t.Errorf("%s: got %v %v, sent %d", name, res, err, len(f.sender.out))
		}
	}
}

func TestHeaderValuesCannotInjectHeaders(t *testing.T) {
	alias, _ := mail.ParseAddress("Support <support@example.com>")
	out := Outgoing{From: alias, To: alias, Subject: "hi\r\nBcc: x@evil.example"}.Build(&Message{Body: []byte("x")})
	if bytes.Contains(out, []byte("\r\nBcc:")) {
		t.Fatalf("header injection: %q", out)
	}
}

func TestAlignment(t *testing.T) {
	cases := map[[2]string]bool{
		{"gmail.com", "gmail.com"}:              true,
		{"proton.me", "proton.me"}:              true,
		{"mail.example.com", "example.com"}:     true,
		{"example.com", "mail.example.com"}:     true,
		{"com", "example.com"}:                  false,
		{"evil-example.com", "example.com"}:     false,
		{"example.com.evil.net", "example.com"}: false,
	}
	for in, want := range cases {
		if got := aligned(in[0], in[1]); got != want {
			t.Errorf("aligned(%q, %q) = %v, want %v", in[0], in[1], got, want)
		}
	}
}

func TestAnAnswerWithUnknownIdsContinuesTheCustomersConversation(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	mail := func(id, refs string) []byte {
		h := "From: Jane Doe <jane@customer.example>\nTo: support@example.com\nSubject: Re: Question about GlassVGL\nMessage-ID: " + id + "\n"
		if refs != "" {
			h += "In-Reply-To: " + refs + "\nReferences: " + refs + "\n"
		}
		return []byte(crlf(h + "Content-Type: text/plain\n\nhi\n"))
	}
	// In order: the second case would join the conversation the first opens.
	cases := []struct {
		name string
		raw  []byte
		same bool
	}{
		{"ids rewritten by the provider", mail("<c5@customer.example>", "<0100abc@email.amazonses.example>"), true},
		{"a brand new message", mail("<c6@customer.example>", ""), false},
	}
	for _, c := range cases {
		name := c.name
		if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", c.raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := replyAddr.FindStringSubmatch(header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Reply-To"))
		if got == nil || (got[1] == token) != c.same {
			t.Errorf("%s: token %v, first %s, want same=%v", name, got, token, c.same)
		}
	}
}

func TestAFailedForwardIsSentWhenTheMailIsDeliveredAgain(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.sender.err = errors.New("smtp down")
	if _, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(customerMail))); err == nil {
		t.Fatal("a failed send must return an error so the mail is delivered again")
	}
	f.sender.err = nil
	res, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(customerMail)))
	if err != nil || res != Forwarded || len(f.sender.out) != 1 {
		t.Fatalf("the retried delivery was not forwarded: %v %v, %d sent", res, err, len(f.sender.out))
	}
	threads, err := f.relay.store.List(ctx, 10)
	if err != nil || len(threads) != 1 {
		t.Fatalf("want one thread, got %d (%v)", len(threads), err)
	}
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(customerMail))); err != nil || res != Dropped || len(f.sender.out) != 1 {
		t.Fatalf("a third delivery after a forward must be dropped as a duplicate: %v %v", res, err)
	}
}

func TestAQuotedLocalPartCannotReachTheEnvelope(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	evil := strings.Replace(customerMail, "MIME-Version", "Reply-To: \"victim@other.example> ORCPT=rfc822;x\"@customer.example\nMIME-Version", 1)
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(evil))); err != nil || res != Forwarded {
		t.Fatalf("mail with an odd Reply-To still reaches the owner: %v %v", res, err)
	}
	threads, _ := f.relay.store.List(ctx, 10)
	if len(threads) != 1 || threads[0].CustomerAddr != "jane@customer.example" {
		t.Fatalf("answers must go to the From address, got %+v", threads)
	}
	bad := strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>", "From: \"victim@other.example> ORCPT=x\"@customer.example", 1)
	if _, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(bad))); !errors.As(err, new(Rejected)) {
		t.Fatalf("a From address with a quoted local part must be refused, got %v", err)
	}
}
