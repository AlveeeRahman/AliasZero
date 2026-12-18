package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/outqueue"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

type envSender struct{ from, rcpt, raw string }

func (e *envSender) Send(_ context.Context, from, rcpt string, raw []byte) error {
	e.from, e.rcpt, e.raw = from, rcpt, string(raw)
	return nil
}

// RFC 3464 section 2: a delivery status notification goes with an empty
// envelope sender, so its own failure can't cause another notice.
func TestTheLateNoticeGoesWithAnEmptyEnvelopeSender(t *testing.T) {
	s := &envSender{}
	cfg := config.Config{Domain: "example.com", ForwardTo: "owner@mail.example"}
	tell := lateNotice(cfg, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tell(context.Background(), store.Queued{ID: "q1", From: "support@example.com", Rcpt: "owner@mail.example", Created: time.Now()},
		outqueue.StoppedKept, errors.New("550 no such user"))
	if s.from != "" || s.rcpt != "owner@mail.example" {
		t.Fatalf("envelope %q -> %q, want <> -> owner", s.from, s.rcpt)
	}
	if !strings.Contains(s.raw, "report-type=delivery-status") || !strings.Contains(s.raw, "queue retry q1") {
		t.Fatalf("notice:\n%s", s.raw)
	}
}

// RFC 5321 sections 4.5.5 and 6.1: a delivery notice goes to the reverse-path
// of the mail it is about. With two inboxes, a late reply from the second
// one goes to that reply's bounce address, where the relay matches it to its
// conversation and its owner, never to the first inbox's ForwardTo.
func TestTheLateNoticeGoesToTheQueuedMailsReversePath(t *testing.T) {
	s := &envSender{}
	cfg := config.Config{Domain: "shop.example", ForwardTo: "owner-a@gmail.example",
		Inboxes: []config.Inbox{{Alias: "billing@shop.example", Owners: []string{"owner-b@gmail.example"}}}}
	tell := lateNotice(cfg, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tell(context.Background(), store.Queued{ID: "q2", From: "reply+b.abcdefghijklmnopqrst@shop.example", Rcpt: "jane@customer.example",
		Raw: []byte("Subject: your refund\r\n\r\nhi\r\n"), Created: time.Now()}, outqueue.Failed, errors.New("550 5.1.1 no such user"))
	if s.from != "" || s.rcpt != "reply+b.abcdefghijklmnopqrst@shop.example" {
		t.Fatalf("envelope %q -> %q, want <> -> the reply's bounce address", s.from, s.rcpt)
	}
}

// RFC 5321 section 4.5.5 and RFC 3464 section 2: no notice is sent about a
// mail that itself had the null reverse-path, such as a note the relay sent.
func TestNoLateNoticeForAMailWithTheNullReversePath(t *testing.T) {
	s := &envSender{}
	cfg := config.Config{Domain: "example.com", ForwardTo: "owner@mail.example"}
	tell := lateNotice(cfg, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tell(context.Background(), store.Queued{ID: "q3", From: "", Rcpt: "owner@mail.example", Created: time.Now()},
		outqueue.Delayed, errors.New("451 try later"))
	if s.rcpt != "" {
		t.Fatalf("a notice went to %q about a mail sent with the null sender", s.rcpt)
	}
}

// A forward to an inbox owner's mailbox has the support address as its
// reverse-path. Its notice goes to that inbox's owners, another one than
// the mailbox that is late where there is one, never to the first
// inbox's ForwardTo.
func TestTheLateNoticeOfAForwardGoesToItsInboxOwners(t *testing.T) {
	s := &envSender{}
	cfg := config.Config{Domain: "shop.example", ForwardTo: "owner-a@gmail.example",
		Inboxes: []config.Inbox{{Alias: "billing@shop.example", Owners: []string{"owner-b@gmail.example", "owner-c@gmail.example"}}}}
	tell := lateNotice(cfg, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tell(context.Background(), store.Queued{ID: "q4", From: "billing@shop.example", Rcpt: "owner-b@gmail.example", Created: time.Now()},
		outqueue.StoppedKept, errors.New("550 mailbox full for good"))
	if s.from != "" || s.rcpt != "owner-c@gmail.example" {
		t.Fatalf("envelope %q -> %q, want <> -> the inbox's other owner", s.from, s.rcpt)
	}
}
