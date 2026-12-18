package relay

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests follow the research note on replayed Outlook mail: Outlook.com
// and Microsoft 365 sign From, Date, Subject and Message-ID but never To, so
// a copy of any recent mail of the owner's could be sent to a start address
// the copier picks. Such mail is held until the owner confirms it.

var confirmAddr = regexp.MustCompile(`reply\+ok\.[a-z2-7]{26}@example\.com`)

// confirmAddrIn is the confirm address a note asks the owner to answer.
func confirmAddrIn(t *testing.T, note string) string {
	t.Helper()
	m := header(t, []byte(note))
	a := confirmAddr.FindString(m.Header.Get("Reply-To"))
	if a == "" {
		t.Fatalf("no confirm address in the note:\n%s", note)
	}
	return a
}

// confirmMail is the owner's answer to a note, from Gmail's example owner;
// provider.mail swaps in the provider's owner.
func confirmMail(to, id string) string {
	return crlf(`From: Owner Name <owner@gmail.example>
To: <` + to + `>
Subject: Re: Confirm
Date: Mon, 30 Nov 2026 10:00:00 +0000
Message-ID: ` + id + `
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

yes
`)
}

func outlook(t *testing.T) (provider, *fixture) {
	t.Helper()
	p := providers[3]
	return p, p.fixture(t)
}

// retarget is a captured signed mail with its unsigned To swapped for addr,
// as a copier would send it.
func retarget(signed []byte, addr string) []byte {
	return []byte(strings.Replace(string(signed), "To: Mallory <mallory@attacker.example>", "To: <"+addr+">", 1))
}

// toCustomers counts mails that went anywhere but the owner's mailbox.
func toCustomers(f *fixture, owner string) int {
	f.sender.mu.Lock()
	defer f.sender.mu.Unlock()
	n := 0
	for _, s := range f.sender.out {
		if s.rcpt != owner {
			n++
		}
	}
	return n
}

func notes(f *fixture, owner string) []string {
	f.sender.mu.Lock()
	defer f.sender.mu.Unlock()
	var out []string
	for _, s := range f.sender.out {
		if s.rcpt == owner {
			out = append(out, string(s.raw))
		}
	}
	return out
}

func TestOutlookStartIsHeldAndOneNoteGoesToTheOwner(t *testing.T) {
	p, f := outlook(t)
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	res, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys))
	if err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	if n := toCustomers(f, p.owner); n != 0 {
		t.Fatalf("%d mails went to customers before the owner confirmed", n)
	}
	ns := notes(f, p.owner)
	if len(ns) != 1 {
		t.Fatalf("want one note, got %d", len(ns))
	}
	m := header(t, []byte(ns[0]))
	if m.Header.Get("Auto-Submitted") != "auto-generated" {
		t.Fatal("the note must say it is automatic, so an out-of-office reply can't confirm it")
	}
	for _, want := range []string{"dan@dan.example", "Permitted free submission route", "the free route is fine", "ignore this"} {
		if !strings.Contains(strings.ReplaceAll(ns[0], "=\r\n", ""), want) {
			t.Fatalf("note lacks %q:\n%s", want, ns[0])
		}
	}
	// A second delivery of the same mail, as a retry, sends no second note.
	if res, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil || res != Replied {
		t.Fatalf("retry: got %v %v", res, err)
	}
	if len(notes(f, p.owner)) != 1 {
		t.Fatal("a retried delivery sent a second note")
	}
}

func TestOwnerConfirmSendsTheHeldStartOnce(t *testing.T) {
	p, f := outlook(t)
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	if _, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil {
		t.Fatal(err)
	}
	ok := confirmAddrIn(t, notes(f, p.owner)[0])
	yes := signNoTime(t, f, p.mail(confirmMail(ok, "<confirm1@mail.example>")), p.keys)
	if res, err := f.relay.Handle(context.Background(), envFrom, ok, yes); err != nil || res != Replied {
		t.Fatalf("confirm: got %v %v", res, err)
	}
	if n := toCustomers(f, p.owner); n != 1 {
		t.Fatalf("want the start sent once, got %d", n)
	}
	to, raw := lastSent(t, f)
	if to != "dan@dan.example" || strings.Contains(raw, p.owner) || strings.Contains(raw, "yes\r\n") {
		t.Fatalf("start went to %q, named the owner or carried the confirmation:\n%s", to, raw)
	}
	// The same confirmation delivered again is a duplicate.
	if res, err := f.relay.Handle(context.Background(), envFrom, ok, yes); err != nil || res != Replied {
		t.Fatalf("same confirmation again: got %v %v", res, err)
	}
	// Another confirmation is refused.
	var rej Rejected
	if _, err := f.relay.Handle(context.Background(), envFrom, ok, signNoTime(t, f, p.mail(confirmMail(ok, "<confirm2@mail.example>")), p.keys)); !errors.As(err, &rej) {
		t.Fatalf("second confirmation: want a refusal, got %v", err)
	}
	// The held mail sent again to its start address is still a duplicate.
	if res, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil || res != Replied {
		t.Fatalf("start again: got %v %v", res, err)
	}
	if n := toCustomers(f, p.owner); n != 1 {
		t.Fatalf("want the start sent once, got %d", n)
	}
}

// Case A of the research note: one captured Outlook mail sent to three
// start addresses in a row.
func TestReplayedOutlookMailToThreeStartAddressesGetsOneNote(t *testing.T) {
	p, f := outlook(t)
	captured := signNoTime(t, f, p.mail(ownerMailToSomeoneElse()), p.keys)
	var rej Rejected
	for i, v := range []string{"victim1@victim.example", "victim2@victim.example", "victim3@victim.example"} {
		start := StartAddress("reply+", "example.com", v)
		_, err := f.relay.Handle(context.Background(), envFrom, start, retarget(captured, start))
		if i == 0 && err != nil {
			t.Fatalf("first copy: %v", err)
		}
		if i > 0 && !errors.As(err, &rej) {
			t.Fatalf("copy %d: want a refusal, got %v", i+1, err)
		}
	}
	if n := toCustomers(f, p.owner); n != 0 {
		t.Fatalf("%d mails reached victims", n)
	}
	if n := len(notes(f, p.owner)); n != 1 {
		t.Fatalf("want one note, got %d", n)
	}
}

// Case B: eight copies at once, to eight start addresses.
func TestEightParallelReplaysMakeOneNote(t *testing.T) {
	for round := 0; round < 20; round++ {
		p, f := outlook(t)
		captured := signNoTime(t, f, p.mail(ownerMailToSomeoneElse()), p.keys)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				v := "victim" + string(rune('a'+i)) + "@victim.example"
				start := StartAddress("reply+", "example.com", v)
				_, _ = f.relay.Handle(context.Background(), envFrom, start, retarget(captured, start))
			}(i)
		}
		wg.Wait()
		if n := toCustomers(f, p.owner); n != 0 {
			t.Fatalf("round %d: %d mails reached victims", round, n)
		}
		if n := len(notes(f, p.owner)); n != 1 {
			t.Fatalf("round %d: want one note, got %d", round, n)
		}
	}
}

// Case C: one Outlook reply naming two reply addresses, delivered to both at
// once. It may go to one conversation only.
func TestOneOutlookReplyToTwoConversationsAtOnceGoesOutOnce(t *testing.T) {
	for round := 0; round < 20; round++ {
		p, f := outlook(t)
		a := f.forward(t)
		other := strings.NewReplacer("jane@customer.example", "bob@other.example", "<c1@customer.example>", "<b1@other.example>").Replace(crlf(customerMail))
		if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(other)); err != nil {
			t.Fatal(err)
		}
		b := replyAddr.FindStringSubmatch(header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Reply-To"))[1]
		raw := strings.Replace(p.mail(ownerReply(a)), "Subject:", "Cc: <reply+"+b+"@example.com>\r\nSubject:", 1)
		signed := signNoTime(t, f, raw, p.keys)
		before := toCustomers(f, p.owner)
		var wg sync.WaitGroup
		for _, tok := range []string{a, b} {
			wg.Add(1)
			go func(tok string) {
				defer wg.Done()
				_, _ = f.relay.Handle(context.Background(), envFrom, "reply+"+tok+"@example.com", signed)
			}(tok)
		}
		wg.Wait()
		if n := toCustomers(f, p.owner) - before; n != 1 {
			t.Fatalf("round %d: the reply went out %d times", round, n)
		}
	}
}

func TestExpiredConfirmationIsRefused(t *testing.T) {
	p, f := outlook(t)
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	if _, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil {
		t.Fatal(err)
	}
	ok := confirmAddrIn(t, notes(f, p.owner)[0])
	f.relay.now = func() time.Time { return time.Date(2026, 12, 1, 10, 0, 1, 0, time.UTC) }
	var rej Rejected
	late := strings.Replace(confirmMail(ok, "<late@mail.example>"), "Mon, 30 Nov 2026 10:00:00", "Tue, 01 Dec 2026 10:00:00", 1)
	if _, err := f.relay.Handle(context.Background(), envFrom, ok, signNoTime(t, f, p.mail(late), p.keys)); !errors.As(err, &rej) || !strings.Contains(rej.Reason, "expired") {
		t.Fatalf("want expired, got %v", err)
	}
	if n := toCustomers(f, p.owner); n != 0 {
		t.Fatalf("%d mails went out", n)
	}
}

func TestConfirmationFromAnotherOwnerAddressOrAStrangerIsRefused(t *testing.T) {
	p, f := outlook(t)
	f.relay.cfg.Owners = append(f.relay.cfg.Owners, "second@outlook.com")
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	if _, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil {
		t.Fatal(err)
	}
	ok := confirmAddrIn(t, notes(f, p.owner)[0])
	var rej Rejected
	other := strings.ReplaceAll(confirmMail(ok, "<c2@mail.example>"), "owner@gmail.example", "second@outlook.com")
	if _, err := f.relay.Handle(context.Background(), envFrom, ok, signNoTime(t, f, other, p.keys)); !errors.As(err, &rej) || !strings.Contains(rej.Reason, "wrote the held mail") {
		t.Fatalf("other owner address: got %v", err)
	}
	stranger := strings.ReplaceAll(confirmMail(ok, "<c3@mail.example>"), "owner@gmail.example", "mallory@outlook.com")
	if _, err := f.relay.Handle(context.Background(), envFrom, ok, signNoTime(t, f, stranger, p.keys)); !errors.As(err, &rej) || rej.Reason != notOwner {
		t.Fatalf("stranger: got %v", err)
	}
	unknown := "reply+ok.aaaaaaaaaaaaaaaaaaaaaaaaaa@example.com"
	if _, err := f.relay.Handle(context.Background(), envFrom, unknown, signNoTime(t, f, p.mail(confirmMail(unknown, "<c4@mail.example>")), p.keys)); !errors.As(err, &rej) || !strings.Contains(rej.Reason, "unknown") {
		t.Fatalf("unknown token: got %v", err)
	}
	if n := toCustomers(f, p.owner); n != 0 {
		t.Fatalf("%d mails went out", n)
	}
}

func TestAnAutomaticAnswerToTheNoteDoesNotConfirm(t *testing.T) {
	p, f := outlook(t)
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	if _, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil {
		t.Fatal(err)
	}
	ok := confirmAddrIn(t, notes(f, p.owner)[0])
	away := strings.Replace(confirmMail(ok, "<away@mail.example>"), "Subject:", "Auto-Submitted: auto-replied\r\nSubject:", 1)
	if res, err := f.relay.Handle(context.Background(), envFrom, ok, signNoTime(t, f, p.mail(away), p.keys)); err != nil || res != Dropped {
		t.Fatalf("got %v %v", res, err)
	}
	if n := toCustomers(f, p.owner); n != 0 {
		t.Fatalf("%d mails went out", n)
	}
}

func TestAFailedSendLeavesTheHeldStartToConfirmAgain(t *testing.T) {
	p, f := outlook(t)
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	if _, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil {
		t.Fatal(err)
	}
	ok := confirmAddrIn(t, notes(f, p.owner)[0])
	yes := signNoTime(t, f, p.mail(confirmMail(ok, "<confirm1@mail.example>")), p.keys)
	f.sender.err = errors.New("smtp dial: connection refused")
	var rej Rejected
	if _, err := f.relay.Handle(context.Background(), envFrom, ok, yes); err == nil || errors.As(err, &rej) {
		t.Fatalf("want a temporary error, got %v", err)
	}
	f.sender.err = nil
	if res, err := f.relay.Handle(context.Background(), envFrom, ok, yes); err != nil || res != Replied {
		t.Fatalf("retry: got %v %v", res, err)
	}
	if n := toCustomers(f, p.owner); n != 1 {
		t.Fatalf("want one send, got %d", n)
	}
}

func TestOutlookStartCanBeRefused(t *testing.T) {
	p, f := outlook(t)
	f.relay.cfg.OutlookStart = OutlookRefuse
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	var rej Rejected
	if _, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); !errors.As(err, &rej) {
		t.Fatalf("want a refusal, got %v", err)
	}
	if len(f.sender.out) != 0 {
		t.Fatal("something was sent")
	}
	// Outlook replies are not affected.
	token := f.forward(t)
	if res, err := f.reply(t, token, signNoTime(t, f, p.mail(ownerReply(token)), p.keys)); err != nil || res != Replied {
		t.Fatalf("reply: got %v %v", res, err)
	}
}

func TestAnUnsignedStartWithoutMessageIDIsRefused(t *testing.T) {
	p, f := outlook(t)
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	raw := strings.Replace(p.mail(ownerStartMail(start)), "Message-ID: <CAstart1@mail.gmail.example>\r\n", "", 1)
	var rej Rejected
	if _, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, raw, p.keys)); !errors.As(err, &rej) || !strings.Contains(rej.Reason, "Message-ID") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if len(f.sender.out) != 0 {
		t.Fatal("something was sent")
	}
}

func TestConfirmationNotesHaveADailyCap(t *testing.T) {
	p, f := outlook(t)
	f.relay.cfg.ConfirmDailyLimit = 2
	for i := 1; i <= 3; i++ {
		start := StartAddress("reply+", "example.com", "dan"+string(rune('0'+i))+"@dan.example")
		raw := strings.Replace(p.mail(ownerStartMail(start)), "<CAstart1@", "<CAstart"+string(rune('0'+i))+"@", 1)
		_, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, raw, p.keys))
		if i < 3 && err != nil {
			t.Fatalf("mail %d: %v", i, err)
		}
		// Over the cap the start waits at the owner's provider and is
		// retried. It must not bounce for good.
		var rej Rejected
		if i == 3 && (!errors.Is(err, ErrQuota) || errors.As(err, &rej)) {
			t.Fatalf("mail 3: want a temporary ErrQuota, got %v", err)
		}
	}
	if n := len(notes(f, p.owner)); n != 2 {
		t.Fatalf("want 2 notes, got %d", n)
	}
}

// A start whose conversation was pruned early by ALIASZERO_KEEP_DAYS is
// still caught when a copy arrives while its Date is in the window.
func TestAPrunedStartIsNotSentAgain(t *testing.T) {
	f := newFixture(t)
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	signed := f.sign(t, ownerStartMail(start))
	if res, err := f.relay.Handle(context.Background(), envFrom, start, signed); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := f.relay.store.Prune(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if res, err := f.relay.Handle(context.Background(), envFrom, start, signed); err != nil || res != Replied {
		t.Fatalf("copy: got %v %v", res, err)
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("the start went out %d times", len(f.sender.out))
	}
}
