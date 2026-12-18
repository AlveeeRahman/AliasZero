package relay

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// subjectStartMail is a new mail from owner to rcpt with the person in the
// Subject.
func subjectStartMail(owner, rcpt, subject, id string) string {
	return crlf(`From: Owner Name <` + owner + `>
To: <` + rcpt + `>
Subject: ` + subject + `
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <` + id + `>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello Dan, your listing is live. Write to ` + owner + ` if not.
`)
}

func TestParseSubjectStart(t *testing.T) {
	for subj, want := range map[string][3]string{
		"dan@dan.example: Your listing is live": {"dan@dan.example", "", "Your listing is live"},
		"  Dan@Dan.Example:Hi":                  {"dan@dan.example", "", "Hi"},
		"Dan Sample <dan@dan.example>: Hi":      {"dan@dan.example", "Dan Sample", "Hi"},
		"<dan@dan.example>: Re: a: b":           {"dan@dan.example", "", "Re: a: b"},
		"dan@dan.example:":                      {"dan@dan.example", "", ""},
	} {
		a, n, r, ok := parseSubjectStart(subj)
		if !ok || a != want[0] || n != want[1] || r != want[2] {
			t.Errorf("parseSubjectStart(%q) = %q %q %q %v", subj, a, n, r, ok)
		}
	}
	for _, bad := range []string{"", "Your listing is live", "Re: dan@dan.example: hi", "dan@localhost: hi",
		"dan@dan.example hi", "dan@dan.example. : hi", "Fwd: x", strings.Repeat("a", 400) + "@x.example: hi"} {
		if _, _, _, ok := parseSubjectStart(bad); ok {
			t.Errorf("parseSubjectStart(%q) accepted", bad)
		}
	}
}

// confirmHeld answers the last confirm note owner got, signed by Outlook.
func confirmHeld(t *testing.T, f *fixture, owner, id string) {
	t.Helper()
	ns := notes(f, owner)
	if len(ns) == 0 {
		t.Fatal("no confirm note")
	}
	ok := confirmAddrIn(t, ns[len(ns)-1])
	yes := signNoTime(t, f, strings.ReplaceAll(confirmMail(ok, "<"+id+">"), "owner@gmail.example", owner), outlookKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, ok, yes); err != nil || res != Replied {
		t.Fatalf("confirm: got %v %v", res, err)
	}
}

// Outlook does not sign To, so its Subject start waits for the owner's
// confirm, then goes out from the support address.
func TestOutlookSubjectStartToTheAliasGoesOutOnceConfirmed(t *testing.T) {
	_, f := newInboxFixture(t, true)
	raw := signNoTime(t, f, subjectStartMail(founderOwner, "founder@example.com", "dan@dan.example: Your listing is live", "s1@outlook.com"), outlookKeys)
	res, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", raw)
	if err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	if n := toCustomers(f, founderOwner); n != 0 {
		t.Fatalf("%d mails went out before the confirm", n)
	}
	confirmHeld(t, f, founderOwner, "c1@outlook.com")
	if n := toCustomers(f, founderOwner); n != 1 {
		t.Fatalf("want one mail to Dan, got %d", n)
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "dan@dan.example" || s.from != "founder@example.com" {
		t.Fatalf("envelope %s -> %s", s.from, s.rcpt)
	}
	m := header(t, s.raw)
	if got := m.Header.Get("Subject"); got != "Your listing is live" {
		t.Fatalf("Subject %q", got)
	}
	if !strings.Contains(m.Header.Get("From"), "founder@example.com") {
		t.Fatalf("From %q", m.Header.Get("From"))
	}
	for _, leak := range []string{founderOwner, "Owner Name", "outlook.com"} {
		if strings.Contains(string(s.raw), leak) {
			t.Fatalf("leaks %q:\n%s", leak, s.raw)
		}
	}
	// Dan answers founder@ and it reaches the founder's own inbox.
	follow := crlf(`From: Dan <dan@dan.example>
To: founder@example.com
Subject: Re: Your listing is live
Date: Mon, 30 Nov 2026 09:00:00 +0000
Message-ID: <d9@dan.example>
In-Reply-To: ` + m.Header.Get("Message-Id") + `
Content-Type: text/plain

Thanks.
`)
	if res, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", []byte(follow)); err != nil || res != Forwarded {
		t.Fatalf("answer: %v %v", res, err)
	}
	if to := f.sender.out[len(f.sender.out)-1].rcpt; to != founderOwner {
		t.Fatalf("answer went to %q", to)
	}
}

func TestProtonSubjectStartGoesOutAsSupport(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	raw := signNoTime(t, f, subjectStartMail(supportOwner, "support@example.com", "dan@dan.example: Hello", "s2@proton.example"), protonKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "dan@dan.example" || s.from != "support@example.com" || header(t, s.raw).Header.Get("Subject") != "Hello" {
		t.Fatalf("got %s -> %s %q", s.from, s.rcpt, header(t, s.raw).Header.Get("Subject"))
	}
}

func TestSubjectStartContactAddressWorksToo(t *testing.T) {
	_, f := newInboxFixture(t, true)
	to := "reply+new.founder@example.com"
	raw := signNoTime(t, f, subjectStartMail(founderOwner, to, "dan@dan.example: Hi", "s3@outlook.com"), outlookKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, to, raw); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	confirmHeld(t, f, founderOwner, "c3@outlook.com")
	if s := f.sender.out[len(f.sender.out)-1]; s.rcpt != "dan@dan.example" || s.from != "founder@example.com" {
		t.Fatalf("got %s -> %s", s.from, s.rcpt)
	}
}

func TestAReplayedSubjectStartGoesOutOnce(t *testing.T) {
	_, f := newInboxFixture(t, true)
	raw := signNoTime(t, f, subjectStartMail(founderOwner, "founder@example.com", "dan@dan.example: Hi", "s4@outlook.com"), outlookKeys)
	for _, to := range []string{"founder@example.com", "founder@example.com"} {
		if _, err := f.relay.Handle(context.Background(), envFrom, to, raw); err != nil {
			t.Fatalf("%s: %v", to, err)
		}
	}
	confirmHeld(t, f, founderOwner, "c4@outlook.com")
	// Sent on to the contact address, which its To doesn't name, it is
	// refused.
	if _, err := f.relay.Handle(context.Background(), envFrom, "reply+new.founder@example.com", raw); err == nil {
		t.Fatal("replay to the contact address accepted")
	}
	if n := toCustomers(f, founderOwner); n != 1 {
		t.Fatalf("a replay went out: %d sends", n)
	}
	// Sent to another support address, whose address its To doesn't name,
	// it is not proven to be the owner's, so it is forwarded as anyone's
	// mail would be and starts nothing.
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil || res != Forwarded {
		t.Fatalf("replay to support@: %v %v", res, err)
	}
	if n := sentTo(f, "dan@dan.example"); n != 1 {
		t.Fatalf("%d sends to Dan", n)
	}
}

func TestASubjectChangedOnACapturedCopyIsRefused(t *testing.T) {
	_, f := newInboxFixture(t, true)
	raw := signNoTime(t, f, subjectStartMail(founderOwner, "founder@example.com", "dan@dan.example: Hi", "s5@outlook.com"), outlookKeys)
	evil := []byte(strings.Replace(string(raw), "Subject: dan@dan.example: Hi", "Subject: eve@evil.example: Hi", 1))
	// The signature no longer verifies, so it is anyone's mail: forwarded to
	// the owner, never sent to the person the Subject names.
	if res, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", evil); err != nil || res != Forwarded {
		t.Fatalf("changed Subject: %v %v", res, err)
	}
	if n := toCustomers(f, founderOwner); n != 0 {
		t.Fatalf("%d mails went out", n)
	}
}

// A Subject start that is not proven to come from the owner, unsigned or
// signed by the wrong key, is handled as anyone's mail: forwarded to the
// owner, never sent on to the person its Subject names.
func TestASpoofedOwnerSubjectStartIsOnlyForwarded(t *testing.T) {
	_, f := newInboxFixture(t, true)
	unsigned := []byte(subjectStartMail(founderOwner, "founder@example.com", "dan@dan.example: Hi", "s6@outlook.com"))
	if res, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", unsigned); err != nil || res != Forwarded {
		t.Fatalf("unsigned owner mail: %v %v", res, err)
	}
	// Signed by a key that is not Outlook's.
	other := newFixtureAt(t, "x@outlook.com", "outlook.com", "selector1")
	forged := signNoTime(t, other, subjectStartMail(founderOwner, "founder@example.com", "dan@dan.example: Hi", "s7@outlook.com"), outlookKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", forged); err != nil || res != Forwarded {
		t.Fatalf("forged signature: %v %v", res, err)
	}
	if n := toCustomers(f, founderOwner); n != 0 {
		t.Fatalf("%d mails went out", n)
	}
}

func TestASubjectStartNeedsASignedSubject(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	keys := []string{"Date", "To", "From", "Message-ID"}
	raw := signNoTime(t, f, subjectStartMail(supportOwner, "support@example.com", "dan@dan.example: Hi", "s8@proton.example"), keys)
	_, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw)
	if err == nil || !strings.Contains(err.Error(), "Subject") {
		t.Fatalf("got %v", err)
	}
}

func TestASubjectStartFromAMailboxThatDoesNotAnswerForTheAliasIsRefused(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	raw := signNoTime(t, f, subjectStartMail(supportOwner, "founder@example.com", "dan@dan.example: Hi", "s9@proton.example"), protonKeys)
	if _, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", raw); err == nil {
		t.Fatal("accepted")
	}
	if len(f.sender.out) != 0 {
		t.Fatal("sent")
	}
}

func TestASubjectStartCantNameTheOwner(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	raw := signNoTime(t, f, subjectStartMail(supportOwner, "support@example.com", founderOwner+": Hi", "s10@proton.example"), protonKeys)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err == nil {
		t.Fatal("accepted")
	}
}

func TestOrdinaryMailToTheAliasIsStillForwarded(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	// The owner's own mail with a plain Subject is forwarded as before.
	raw := signNoTime(t, f, subjectStartMail(supportOwner, "support@example.com", "Testing the support address", "s11@proton.example"), protonKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	// A stranger whose Subject starts with an address is a customer.
	cust := []byte(crlf(strings.Replace(customerMail, "Subject: ", "Subject: dan@dan.example: ", 1)))
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", cust); err != nil || res != Forwarded {
		t.Fatalf("customer: got %v %v", res, err)
	}
	if s := f.sender.out[len(f.sender.out)-1]; s.rcpt != supportOwner {
		t.Fatalf("went to %q", s.rcpt)
	}
}

func TestAnEncodedSubjectStartIsDecoded(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	raw := signNoTime(t, f, subjectStartMail(supportOwner, "support@example.com", "=?utf-8?q?dan=40dan=2Eexample=3A_Caf=C3=A9?=", "s12@proton.example"), protonKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "dan@dan.example" {
		t.Fatalf("to %q", s.rcpt)
	}
	if got := header(t, s.raw).Header.Get("Subject"); !strings.Contains(got, "Caf") || strings.Contains(got, "dan@") {
		t.Fatalf("Subject %q", got)
	}
}

func TestASubjectStartWithThePersonAlsoInCcIsRefused(t *testing.T) {
	_, f := newInboxFixture(t, true)
	m := strings.Replace(subjectStartMail(founderOwner, "founder@example.com", "dan@dan.example: Hi", "s9@outlook.com"),
		"To: <founder@example.com>", "To: <founder@example.com>\r\nCc: Dan <dan@dan.example>", 1)
	var rej Rejected
	if _, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", signNoTime(t, f, m, outlookKeys)); !errors.As(err, &rej) {
		t.Fatalf("want a refusal, got %v", err)
	}
	if n := toCustomers(f, founderOwner); n != 0 {
		t.Fatalf("%d sends", n)
	}
}

// One Outlook mailbox that answers for two support addresses can't show
// which one it wrote to, because Outlook does not sign To. Its Subject start
// waits for the confirm mail and then goes out as the address it was sent to.
func TestAnOutlookMailboxWithTwoAliasesConfirmsASubjectStart(t *testing.T) {
	_, f := newInboxFixture(t, false)
	raw := signNoTime(t, f, subjectStartMail(founderOwner, "support@example.com", "dan@dan.example: Hello", "s10@outlook.com"), outlookKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	if n := toCustomers(f, founderOwner); n != 0 {
		t.Fatalf("sent before the confirm: %d", n)
	}
	ns := notes(f, founderOwner)
	if len(ns) != 1 {
		t.Fatalf("want one confirm note, got %d", len(ns))
	}
	ok := confirmAddrIn(t, ns[0])
	yes := signNoTime(t, f, strings.ReplaceAll(confirmMail(ok, "<c10@outlook.com>"), "owner@gmail.example", founderOwner), outlookKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, ok, yes); err != nil || res != Replied {
		t.Fatalf("confirm: got %v %v", res, err)
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "dan@dan.example" || s.from != "support@example.com" || header(t, s.raw).Header.Get("Subject") != "Hello" {
		t.Fatalf("got %s -> %s %q", s.from, s.rcpt, header(t, s.raw).Header.Get("Subject"))
	}
}

// Outlook signs Subject but not To. A captured Outlook mail the owner wrote
// to a colleague, with a Subject that happens to start with an address, can
// have its To rewritten to the support address. So any Subject start whose
// To is not signed waits for the owner's confirm, however many support
// addresses the mailbox answers for.
func TestAnOutlookSubjectStartWithAnUnsignedToIsAlwaysConfirmed(t *testing.T) {
	_, f := newInboxFixture(t, true)
	sent := subjectStartMail(founderOwner, "colleague@outlook.com", "jane@customer.example: notes from the call", "p7@outlook.com")
	signed := signNoTime(t, f, sent, outlookKeys)
	moved := []byte(strings.Replace(string(signed), "To: <colleague@outlook.com>", "To: <founder@example.com>", 1))
	if res, err := f.relay.Handle(context.Background(), envFrom, "founder@example.com", moved); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	if n := toCustomers(f, founderOwner); n != 0 {
		t.Fatalf("%d mails went out before the owner confirmed", n)
	}
	if ns := notes(f, founderOwner); len(ns) != 1 || confirmAddrIn(t, ns[0]) == "" {
		t.Fatalf("want one confirm note, got %d", len(ns))
	}
}
