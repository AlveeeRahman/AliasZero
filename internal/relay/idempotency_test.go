package relay

import (
	"bytes"
	"context"
	"errors"
	"net/textproto"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// noIDs is a customer message with no Message-ID and no Date, so a retry
// would get a new id and date unless the first try's are reused.
const noIDs = `From: Jane Doe <jane@customer.example>
To: support@example.com
Subject: No ids
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello without ids.
`

// lostAnswer sends the message, then reports a failure, like a connection
// that drops after the provider took the mail.
type lostAnswer struct {
	inner *fakeSender
	after []error // what each call returns once the message is recorded
	calls int
}

func (l *lostAnswer) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	l.calls++
	if err := l.inner.Send(ctx, from, rcpt, raw); err != nil {
		return err
	}
	if l.calls <= len(l.after) {
		return l.after[l.calls-1]
	}
	return nil
}

func idemKey(t *testing.T, raw []byte) string {
	t.Helper()
	return header(t, raw).Header.Get("Resend-Idempotency-Key")
}

func TestRetriedForwardIsSentTheSame(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.IdempotencyKeys = true
	ls := &lostAnswer{inner: f.sender, after: []error{errors.New("read tcp: connection reset")}}
	f.relay.send = ls
	if _, err := handleMail(t, f, noIDs); err == nil {
		t.Fatal("a lost answer counted as sent")
	}
	key := "forward " + strings.ToLower(f.relay.cfg.ForwardTo) + " " + rawKey([]byte(crlf(noIDs)))
	if _, err := f.relay.store.PendingSend(context.Background(), key); err != nil {
		t.Fatalf("no record of the send that may have gone out: %v", err)
	}
	if res, err := handleMail(t, f, noIDs); err != nil || res != Forwarded {
		t.Fatalf("retry: %v %v", res, err)
	}
	if len(f.sender.out) != 2 {
		t.Fatalf("sends %d", len(f.sender.out))
	}
	a, b := f.sender.out[0].raw, f.sender.out[1].raw
	if !bytes.Equal(a, b) {
		t.Fatalf("retry differs:\n%s\n---\n%s", a, b)
	}
	k := idemKey(t, a)
	if !strings.HasPrefix(k, "aliaszero-forward-") || len(k) != len("aliaszero-forward-")+64 {
		t.Fatalf("key %q", k)
	}
	// The conversation is recorded under the token the provider has.
	m := replyAddr.FindSubmatch(a)
	if m == nil {
		t.Fatal("no reply address")
	}
	if _, err := f.relay.store.Thread(context.Background(), string(m[1])); err != nil {
		t.Fatalf("thread of the sent token: %v", err)
	}
	if n, _ := f.relay.store.ListFailures(context.Background(), 10); len(n) != 1 {
		t.Fatalf("failures %d", len(n))
	}
	// The record of the send is gone once the forward is recorded.
	if _, err := f.relay.store.PendingSend(context.Background(), key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pending after send: %v", err)
	}
}

func TestProviderSaysTheForwardAlreadyWentOut(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.IdempotencyKeys = true
	ls := &lostAnswer{inner: f.sender, after: []error{
		errors.New("i/o timeout"),
		&textproto.Error{Code: 554, Msg: "409 invalid_idempotent_request"},
	}}
	f.relay.send = ls
	_, _ = handleMail(t, f, customerMail)
	res, err := handleMail(t, f, customerMail)
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	// Recorded, so a third delivery is a duplicate and sends nothing.
	before := len(f.sender.out)
	if res, err := handleMail(t, f, customerMail); err != nil || res == Forwarded || len(f.sender.out) != before {
		t.Fatalf("third: %v %v sends %d", res, err, len(f.sender.out)-before)
	}
}

func TestConcurrentIdempotentSendIsRetriedLater(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.IdempotencyKeys = true
	f.sender.err = &textproto.Error{Code: 451, Msg: "concurrent_idempotent_requests"}
	if _, err := handleMail(t, f, customerMail); !errors.Is(err, ErrInFlight) {
		t.Fatalf("got %v", err)
	}
}

func TestRefusedForwardStartsAfresh(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.IdempotencyKeys = true
	f.sender.err = &textproto.Error{Code: 550, Msg: "5.7.1 refused"}
	var rej Rejected
	if _, err := handleMail(t, f, noIDs); !errors.As(err, &rej) {
		t.Fatalf("got %v", err)
	}
	key := "forward " + strings.ToLower(f.relay.cfg.ForwardTo) + " " + rawKey([]byte(crlf(noIDs)))
	if _, err := f.relay.store.PendingSend(context.Background(), key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pending after a refusal: %v", err)
	}
}

func TestNoIdempotencyKeyWhenOff(t *testing.T) {
	f := newFixture(t)
	if _, err := handleMail(t, f, customerMail); err != nil {
		t.Fatal(err)
	}
	if k := idemKey(t, f.sender.out[0].raw); k != "" {
		t.Fatalf("key %q", k)
	}
}
