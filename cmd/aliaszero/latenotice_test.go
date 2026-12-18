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
