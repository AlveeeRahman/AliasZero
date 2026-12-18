package relay

import (
	"context"
	"errors"
	"io"
	"mime/quotedprintable"
	"strings"
	"testing"
)

// answer is what the sending server sees: the result and the refusal text.
func answer(res Result, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	return "ok: " + string(res)
}

// A forged mail that only claims to come from the owner must get the answer
// a stranger gets, or the answer confirms which address is the owner's.
func TestAForgedOwnerSubjectStartGetsWhatAStrangerGets(t *testing.T) {
	_, f := newInboxFixture(t, true)
	owner := []byte(subjectStartMail(founderOwner, "founder@example.com", "dan@dan.example: Hi", "o1@outlook.com"))
	stranger := []byte(subjectStartMail("someone@outlook.com", "founder@example.com", "dan@dan.example: Hi", "o2@outlook.com"))
	a := answer(f.relay.Handle(context.Background(), envFrom, "founder@example.com", owner))
	b := answer(f.relay.Handle(context.Background(), envFrom, "founder@example.com", stranger))
	if a != b {
		t.Fatalf("owner probe got %q, stranger probe got %q", a, b)
	}
	if n := toCustomers(f, founderOwner); n != 0 {
		t.Fatalf("%d mails went to the person a forged Subject start names", n)
	}
}

// A real signed mail from the owner, sent on to a start address it was never
// written to, must get the stranger's answer too. The owner learns the reason
// in a note to their own mailbox.
func TestASignedOwnerMailAtAStartAddressGetsTheStrangerAnswer(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	rcpt := "reply+new.someone=probe.example@example.com"
	msg := strings.Replace(subjectStartMail(supportOwner, "friend@probe.example", "Lunch", "o3@proton.example"),
		"Hello Dan", "Hello friend", 1)
	owner := signNoTime(t, f, msg, protonKeys)
	stranger := []byte(subjectStartMail("someone@proton.example", rcpt, "Lunch", "o4@proton.example"))
	a := answer(f.relay.Handle(context.Background(), envFrom, rcpt, owner))
	b := answer(f.relay.Handle(context.Background(), envFrom, rcpt, stranger))
	if a != b {
		t.Fatalf("owner probe got %q, stranger probe got %q", a, b)
	}
	if n := refusalNote(f, supportOwner); !strings.Contains(n, "signed To or Cc") {
		t.Fatalf("owner note: %q", n)
	}
	// A second copy the same day adds no second note.
	_, _ = f.relay.Handle(context.Background(), envFrom, rcpt, owner)
	if ns := notes(f, supportOwner); len(ns) != 1 {
		t.Fatalf("%d owner notes after a second copy", len(ns))
	}
}

// An old signed reply from the owner gets the stranger's answer as well.
func TestAnOldSignedOwnerMailGetsTheStrangerAnswer(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	rcpt := "reply+new.someone=probe.example@example.com"
	msg := strings.Replace(subjectStartMail(supportOwner, rcpt, "Lunch", "o5@proton.example"),
		"Mon, 30 Nov 2026", "Mon, 2 Nov 2026", 1)
	owner := signNoTime(t, f, msg, protonKeys)
	_, err := f.relay.Handle(context.Background(), envFrom, rcpt, owner)
	if !refusedAsStranger(f, supportOwner, err, "too old") {
		t.Fatalf("old owner mail got %v, note %q", err, refusalNote(f, supportOwner))
	}
}

// refusalNote returns the text of the last note that told owner why a mail
// from their mailbox was refused, or "" when there is none.
func refusalNote(f *fixture, owner string) string {
	text := ""
	for _, n := range notes(f, owner) {
		if !strings.Contains(n, "AliasZero refused a mail from your mailbox") {
			continue
		}
		_, body, _ := strings.Cut(n, "\r\n\r\n")
		b, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
		if err != nil {
			return n
		}
		text = string(b)
	}
	return text
}

// refusedAsStranger reports whether err is the answer a stranger gets and the
// owner's note names reason.
func refusedAsStranger(f *fixture, owner string, err error, reason string) bool {
	var rej Rejected
	return errors.As(err, &rej) && rej.Reason == notOwner && strings.Contains(refusalNote(f, owner), reason)
}

// sentTo counts mails that went to rcpt.
func sentTo(f *fixture, rcpt string) int {
	f.sender.mu.Lock()
	defer f.sender.mu.Unlock()
	n := 0
	for _, s := range f.sender.out {
		if s.rcpt == rcpt {
			n++
		}
	}
	return n
}
