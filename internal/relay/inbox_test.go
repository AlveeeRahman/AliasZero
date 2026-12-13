package relay

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// The owner answers support@ from a Proton mailbox and founder@ from an
// Outlook.com mailbox. Founder is listed first on purpose: a start must go
// out as the address its writer answers for, not as the first one.
const (
	supportOwner = "owner@proton.example"
	founderOwner = "owner@outlook.com"
)

// newInboxFixture is a relay with two support addresses. With inboxes set,
// founder@ has its own inbox (founderOwner) and support@ keeps the shared
// one (supportOwner). Without, both owners share one inbox, as in 1.7. It
// returns one signer per owner, both on the same relay.
func newInboxFixture(t *testing.T, inboxes bool) (support, founder *fixture) {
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
	support = &fixture{domain: "proton.example", selector: "protonmail", cnames: map[string]string{}}
	founder = &fixture{domain: "outlook.com", selector: "selector1", cnames: map[string]string{}}
	records := map[string]string{}
	for _, f := range []*fixture{support, founder} {
		if f.key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
		pub, _ := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
		records[f.selector+"._domainkey."+f.domain] = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
	}
	lookup := func(name string) ([]string, error) {
		if r, ok := records[name]; ok {
			return []string{r}, nil
		}
		return nil, errors.New("no such record")
	}
	cname := func(string) (string, error) { return "", errors.New("no such record") }
	founderAlias, _ := mail.ParseAddress("Founder <founder@example.com>")
	supportAlias, _ := mail.ParseAddress("Example Support <support@example.com>")
	cfg := Config{
		Domain:      "example.com",
		Aliases:     []*mail.Address{founderAlias, supportAlias},
		Owners:      []string{supportOwner},
		ForwardTo:   supportOwner,
		ReplyPrefix: "reply+",
		RequireDKIM: true,
		LookupTXT:   lookup,
		LookupCNAME: cname,
	}
	if inboxes {
		cfg.Inboxes = []Inbox{{Alias: "founder@example.com", Owners: []string{founderOwner}}}
	} else {
		cfg.Owners = []string{supportOwner, founderOwner}
	}
	snd := &fakeSender{}
	r := New(cfg, st, snd, nil)
	r.now = func() time.Time { return time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) }
	support.relay, support.sender = r, snd
	founder.relay, founder.sender = r, snd
	return support, founder
}

// customerTo is customerMail sent to another support address.
func customerTo(alias string) []byte {
	return []byte(crlf(strings.Replace(customerMail, "To: support@example.com", "To: "+alias, 1)))
}

// forwardTo sends customerMail to alias and returns the forward's token and
// the mailbox it went to.
func forwardTo(t *testing.T, f *fixture, alias string, raw []byte) (string, string) {
	t.Helper()
	if res, err := f.relay.Handle(context.Background(), envFrom, alias, raw); err != nil || res != Forwarded {
		t.Fatalf("forward to %s: got %v %v", alias, res, err)
	}
	s := f.sender.out[len(f.sender.out)-1]
	return replyAddr.FindStringSubmatch(header(t, s.raw).Header.Get("Reply-To"))[1], s.rcpt
}

// replyFrom is ownerReply written by owner, signed by the owner's provider.
func replyFrom(t *testing.T, f *fixture, owner, token string) []byte {
	t.Helper()
	keys := protonKeys
	if owner == founderOwner {
		keys = outlookKeys
	}
	raw := strings.ReplaceAll(ownerReply(token), "owner@gmail.example", owner)
	// Each owner's reply is its own mail, with its own Message-ID.
	raw = strings.Replace(raw, "<CAowner1@mail.gmail.example>", "<"+strings.Split(owner, "@")[1]+"-"+token+"@mail.example>", 1)
	return signNoTime(t, f, raw, keys)
}

func TestFounderMailLandsInItsOwnInboxAndSupportMailInTheShared(t *testing.T) {
	support, _ := newInboxFixture(t, true)
	if _, to := forwardTo(t, support, "founder@example.com", customerTo("founder@example.com")); to != founderOwner {
		t.Fatalf("founder@ mail went to %q", to)
	}
	if _, to := forwardTo(t, support, "support@example.com", []byte(crlf(strings.Replace(customerMail, "<c1@", "<c2@", 1)))); to != supportOwner {
		t.Fatalf("support@ mail went to %q", to)
	}
}

func TestAnOutlookReplyGoesOutAsFounderAndNeverNamesTheOwner(t *testing.T) {
	_, founder := newInboxFixture(t, true)
	token, _ := forwardTo(t, founder, "founder@example.com", customerTo("founder@example.com"))
	res, err := founder.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", replyFrom(t, founder, founderOwner, token))
	if err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	s := founder.sender.out[len(founder.sender.out)-1]
	m := header(t, s.raw)
	if s.from != "founder@example.com" || s.rcpt != "jane@customer.example" || !strings.Contains(m.Header.Get("From"), "<founder@example.com>") {
		t.Fatalf("envelope %s -> %s, From %q", s.from, s.rcpt, m.Header.Get("From"))
	}
	for _, private := range []string{founderOwner, supportOwner, "outlook.com", "proton.example"} {
		if strings.Contains(strings.ToLower(string(s.raw)), private) {
			t.Fatalf("the reply names %q:\n%s", private, s.raw)
		}
	}
}

func TestOneInboxCannotAnswerAsTheOther(t *testing.T) {
	support, founder := newInboxFixture(t, true)
	supportToken, _ := forwardTo(t, support, "support@example.com", []byte(crlf(customerMail)))
	founderToken, _ := forwardTo(t, support, "founder@example.com", []byte(crlf(strings.Replace(strings.Replace(customerMail, "To: support@example.com", "To: founder@example.com", 1), "<c1@", "<c3@", 1))))
	sentBefore := len(support.sender.out)
	var rej Rejected
	// Outlook, founder@'s mailbox, answers a support@ conversation.
	if _, err := founder.relay.Handle(context.Background(), envFrom, "reply+"+supportToken+"@example.com", replyFrom(t, founder, founderOwner, supportToken)); !errors.As(err, &rej) || rej.Reason != notOwner {
		t.Fatalf("Outlook as support@: want %q, got %v", notOwner, err)
	}
	// Proton, support@'s mailbox, answers a founder@ conversation.
	if _, err := support.relay.Handle(context.Background(), envFrom, "reply+"+founderToken+"@example.com", replyFrom(t, support, supportOwner, founderToken)); !errors.As(err, &rej) || rej.Reason != notOwner {
		t.Fatalf("Proton as founder@: want %q, got %v", notOwner, err)
	}
	if len(support.sender.out) != sentBefore {
		t.Fatal("a refused reply sent mail")
	}
	// Each still answers its own.
	if res, err := founder.relay.Handle(context.Background(), envFrom, "reply+"+founderToken+"@example.com", replyFrom(t, founder, founderOwner, founderToken)); err != nil || res != Replied {
		t.Fatalf("Outlook as founder@: got %v %v", res, err)
	}
	if res, err := support.relay.Handle(context.Background(), envFrom, "reply+"+supportToken+"@example.com", replyFrom(t, support, supportOwner, supportToken)); err != nil || res != Replied {
		t.Fatalf("Proton as support@: got %v %v", res, err)
	}
	if from := support.sender.out[len(support.sender.out)-1].from; from != "support@example.com" {
		t.Fatalf("Proton's reply went out as %q", from)
	}
}

func TestStartsGoOutAsTheWritersOwnAddress(t *testing.T) {
	support, founder := newInboxFixture(t, true)
	// Proton signs To, so its start goes out at once, as support@ although
	// founder@ is listed first.
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	raw := signNoTime(t, support, strings.ReplaceAll(ownerStartMail(start), "owner@gmail.example", supportOwner), protonKeys)
	if res, err := support.relay.Handle(context.Background(), envFrom, start, raw); err != nil || res != Replied {
		t.Fatalf("Proton start: got %v %v", res, err)
	}
	if s := support.sender.out[len(support.sender.out)-1]; s.from != "support@example.com" || s.rcpt != "dan@dan.example" {
		t.Fatalf("Proton start: %s -> %s", s.from, s.rcpt)
	}
	// Outlook signs no To, so its start waits for the owner's answer to a
	// note, as in 1.7, then goes out as founder@.
	start = StartAddress("reply+", "example.com", "eve@eve.example")
	raw = signNoTime(t, founder, strings.ReplaceAll(strings.Replace(ownerStartMail(start), "<CAstart1@", "<CAstart2@", 1), "owner@gmail.example", founderOwner), outlookKeys)
	if res, err := founder.relay.Handle(context.Background(), envFrom, start, raw); err != nil || res != Replied {
		t.Fatalf("Outlook start: got %v %v", res, err)
	}
	note := founder.sender.out[len(founder.sender.out)-1]
	if note.rcpt != founderOwner || note.from != "founder@example.com" {
		t.Fatalf("note %s -> %s", note.from, note.rcpt)
	}
	ok := confirmAddrIn(t, string(note.raw))
	confirm := signNoTime(t, founder, strings.ReplaceAll(confirmMail(ok, "<confirm9@mail.example>"), "owner@gmail.example", founderOwner), outlookKeys)
	if res, err := founder.relay.Handle(context.Background(), envFrom, ok, confirm); err != nil || res != Replied {
		t.Fatalf("confirm: got %v %v", res, err)
	}
	s := founder.sender.out[len(founder.sender.out)-1]
	if s.from != "founder@example.com" || s.rcpt != "eve@eve.example" || strings.Contains(strings.ToLower(string(s.raw)), "outlook.com") {
		t.Fatalf("Outlook start: %s -> %s\n%s", s.from, s.rcpt, s.raw)
	}
}

func TestMailToOneAddressDoesNotContinueTheOthersConversation(t *testing.T) {
	support, _ := newInboxFixture(t, true)
	supportToken, _ := forwardTo(t, support, "support@example.com", []byte(crlf(customerMail)))
	// Jane answers the support@ forward but writes to founder@.
	answer := strings.Replace(customerMail, "To: support@example.com", "To: founder@example.com", 1)
	answer = strings.Replace(answer, "Message-ID: <c1@customer.example>", "Message-ID: <c4@customer.example>\nIn-Reply-To: <c1@customer.example>\nReferences: <c1@customer.example>", 1)
	token, to := forwardTo(t, support, "founder@example.com", []byte(crlf(answer)))
	if token == supportToken || to != founderOwner {
		t.Fatalf("founder@ mail joined the support@ conversation (%v) or went to %q", token == supportToken, to)
	}
}

// With no inboxes, 1.7 behaviour: one inbox for every address, any owner
// answers any conversation, and a customer's answer to another address
// continues the same conversation.
func TestWithoutInboxesEveryAddressSharesOneInbox(t *testing.T) {
	support, founder := newInboxFixture(t, false)
	token, to := forwardTo(t, support, "founder@example.com", customerTo("founder@example.com"))
	if to != supportOwner {
		t.Fatalf("founder@ mail went to %q", to)
	}
	answer := strings.Replace(customerMail, "Message-ID: <c1@customer.example>", "Message-ID: <c5@customer.example>\nIn-Reply-To: <c1@customer.example>\nReferences: <c1@customer.example>", 1)
	if again, to := forwardTo(t, support, "support@example.com", []byte(crlf(answer))); again != token || to != supportOwner {
		t.Fatalf("1.7 continued the conversation across addresses, got new=%v to %q", again != token, to)
	}
	if res, err := founder.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", replyFrom(t, founder, founderOwner, token)); err != nil || res != Replied {
		t.Fatalf("Outlook reply: got %v %v", res, err)
	}
	if res, err := support.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", replyFrom(t, support, supportOwner, token)); err != nil || res != Replied {
		t.Fatalf("Proton reply: got %v %v", res, err)
	}
	// A start goes out as the first address, as in 1.7.
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	raw := signNoTime(t, support, strings.ReplaceAll(ownerStartMail(start), "owner@gmail.example", supportOwner), protonKeys)
	if res, err := support.relay.Handle(context.Background(), envFrom, start, raw); err != nil || res != Replied {
		t.Fatalf("start: got %v %v", res, err)
	}
	if from := support.sender.out[len(support.sender.out)-1].from; from != "founder@example.com" {
		t.Fatalf("start went out as %q", from)
	}
}

// A mailbox that answers for several addresses can pick which one a start
// comes from, and can't pick one it does not answer for.
func TestAStartCanPickWhichSupportAddressItComesFrom(t *testing.T) {
	support, _ := newInboxFixture(t, false)
	// Without a choice it goes out as the first address, founder@.
	start := StartAddressAs("reply+", "example.com", "dan@dan.example", "support")
	raw := signNoTime(t, support, strings.ReplaceAll(ownerStartMail(start), "owner@gmail.example", supportOwner), protonKeys)
	if res, err := support.relay.Handle(context.Background(), envFrom, start, raw); err != nil || res != Replied {
		t.Fatalf("start as support@: got %v %v", res, err)
	}
	if s := support.sender.out[len(support.sender.out)-1]; s.from != "support@example.com" || s.rcpt != "dan@dan.example" {
		t.Fatalf("start went %s -> %s", s.from, s.rcpt)
	}

	split, _ := newInboxFixture(t, true)
	start = StartAddressAs("reply+", "example.com", "eve@eve.example", "founder")
	raw = signNoTime(t, split, strings.ReplaceAll(ownerStartMail(start), "owner@gmail.example", supportOwner), protonKeys)
	sent := len(split.sender.out)
	_, err := split.relay.Handle(context.Background(), envFrom, start, raw)
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Error(), "does not answer for founder@example.com") {
		t.Fatalf("Proton wrote as founder@: %v", err)
	}
	if len(split.sender.out) != sent {
		t.Fatal("a refused start still sent mail")
	}
}
