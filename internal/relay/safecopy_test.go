package relay

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"sync"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
)

type fakeSafe struct {
	mu        sync.Mutex
	saved     []safecopy.Copy
	keys      []string
	delivered []string
}

func (f *fakeSafe) Save(_ context.Context, c safecopy.Copy, key string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saved = append(f.saved, c)
	f.keys = append(f.keys, key)
	return "0123456789abcdef", nil
}

func (f *fakeSafe) Delivered(_ context.Context, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delivered = append(f.delivered, key)
}

func TestSafeCopyOfAForwardThatFailed(t *testing.T) {
	f := newFixture(t)
	safe := &fakeSafe{}
	f.relay.cfg.Safe = safe
	raw := []byte(crlf(customerMail))
	ctx := context.Background()

	// A temporary failure: the sending server still has the mail, and a
	// copy is kept too.
	f.sender.err = errors.New("smtp dial: connection refused")
	if _, err := f.relay.Handle(ctx, envFrom, "support@example.com", raw); err == nil {
		t.Fatal("want a temporary error")
	}
	if len(safe.saved) != 1 {
		t.Fatalf("%d copies", len(safe.saved))
	}
	c := safe.saved[0]
	if c.Kind != FailedForward || c.Stage != safecopy.StageReceived || c.Reason != safecopy.ReasonWaiting ||
		c.EnvFrom != envFrom || c.Rcpt != "support@example.com" || string(c.Raw) != string(raw) {
		t.Fatalf("copy %+v", c)
	}
	if !strings.Contains(safe.keys[0], "c1@customer.example") {
		t.Fatalf("key %q", safe.keys[0])
	}
	// The retry goes through: the copy is removed.
	f.sender.err = nil
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", raw); err != nil || res != Forwarded {
		t.Fatalf("retry: %v %v", res, err)
	}
	if len(safe.delivered) != 1 || safe.delivered[0] != safe.keys[0] {
		t.Fatalf("delivered %v", safe.delivered)
	}
	// A duplicate of a mail already forwarded is dropped, which says
	// nothing about a copy: none is removed.
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", raw); err != nil || res != Dropped {
		t.Fatalf("duplicate: %v %v", res, err)
	}
	if len(safe.delivered) != 1 {
		t.Fatalf("a duplicate removed a copy: %v", safe.delivered)
	}
}

func TestSafeCopyOfARefusedReply(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	safe := &fakeSafe{}
	f.relay.cfg.Safe = safe
	f.sender.err = fmt.Errorf("smtp rcpt: %w", &textproto.Error{Code: 550, Msg: "5.1.1 <jane@customer.example> no such user"})
	if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); !errors.As(err, new(Rejected)) {
		t.Fatalf("want a rejection, got %v", err)
	}
	if len(safe.saved) != 1 {
		t.Fatalf("%d copies", len(safe.saved))
	}
	c := safe.saved[0]
	if c.Kind != FailedReply || c.Reason != safecopy.ReasonRefused || c.MaybeSent {
		t.Fatalf("copy %+v", c)
	}
	if strings.Contains(c.Detail, "jane@customer.example") {
		t.Fatalf("detail names the address: %q", c.Detail)
	}
}

func TestNoSafeCopyOfMailRefusedOnPurpose(t *testing.T) {
	f := newFixture(t)
	safe := &fakeSafe{}
	f.relay.cfg.Safe = safe
	ctx := context.Background()
	// Unknown recipient, and a broken message: the relay's own refusals.
	f.relay.Handle(ctx, envFrom, "nobody@example.com", []byte(crlf(customerMail)))
	f.relay.Handle(ctx, envFrom, "support@example.com", []byte("not a mail"))
	// A mail loop, dropped on purpose.
	loop := strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>", "From: Example Support <support@example.com>", 1)
	f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(loop)))
	if len(safe.saved) != 0 {
		t.Fatalf("copies of refused mail: %+v", safe.saved)
	}
}
