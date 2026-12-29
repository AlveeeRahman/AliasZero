package relay

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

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

// Another mail that reuses the Message-ID, from another sender, does not
// remove the copy of the first one.
func TestAReusedMessageIDDoesNotRemoveACopy(t *testing.T) {
	f := newFixture(t)
	safe := &fakeSafe{}
	f.relay.cfg.Safe = safe
	ctx := context.Background()
	f.sender.err = fmt.Errorf("smtp data: %w", &textproto.Error{Code: 552, Msg: "5.3.4 message too big"})
	if _, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(customerMail))); err == nil {
		t.Fatal("want a refusal")
	}
	f.sender.err = nil
	other := strings.Replace(customerMail, "Jane Doe <jane@customer.example>", "Mallory <mallory@other.example>", 1)
	if res, err := f.relay.Handle(ctx, "bounces@other.example", "support@example.com", []byte(crlf(other))); err != nil || res != Forwarded {
		t.Fatalf("other mail: %v %v", res, err)
	}
	if len(safe.saved) != 1 || len(safe.delivered) != 1 || safe.delivered[0] == safe.keys[0] {
		t.Fatalf("saved %v delivered %v", safe.keys, safe.delivered)
	}
}

// A forward the owner's provider refuses as spam or by policy (5.7.x) is
// kept too: with a forward, AliasZero is the sender, so such a code can also
// mean that AliasZero's own sending setup failed (RFC 7372 codes such as
// 5.7.26). The size shares keep junk from taking the folder.
func TestSafeCopyOfAForwardRefusedByPolicy(t *testing.T) {
	f := newFixture(t)
	safe := &fakeSafe{}
	f.relay.cfg.Safe = safe
	f.sender.err = fmt.Errorf("smtp data: %w", &textproto.Error{Code: 550, Msg: "5.7.26 Unauthenticated email is not accepted"})
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail))); !errors.As(err, new(Rejected)) {
		t.Fatalf("want a refusal, got %v", err)
	}
	if len(safe.saved) != 1 || safe.saved[0].Reason != safecopy.ReasonRefused {
		t.Fatalf("copies %+v", safe.saved)
	}
}

// A confirmed held start that fails keeps the held mail itself, under its
// own key, not the owner's answer to the confirmation note. Once it goes
// out, that copy is removed.
func TestSafeCopyOfAConfirmedStartKeepsTheHeldMail(t *testing.T) {
	p, f := outlook(t)
	safe := &fakeSafe{}
	f.relay.cfg.Safe = safe
	ctx := context.Background()
	start := StartAddress("reply+", "example.com", "dan@dan.example")
	startMail := signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)
	if _, err := f.relay.Handle(ctx, envFrom, start, startMail); err != nil {
		t.Fatal(err)
	}
	ok := confirmAddrIn(t, notes(f, p.owner)[0])
	yes := signNoTime(t, f, p.mail(confirmMail(ok, "<confirm9@mail.example>")), p.keys)
	f.sender.err = errors.New("smtp dial: connection refused")
	if _, err := f.relay.Handle(ctx, envFrom, ok, yes); err == nil {
		t.Fatal("want a temporary error")
	}
	if len(safe.saved) != 1 {
		t.Fatalf("%d copies", len(safe.saved))
	}
	c := safe.saved[0]
	if c.Kind != FailedStart || c.Rcpt != start || string(c.Raw) != string(startMail) || !strings.HasPrefix(safe.keys[0], "held ") {
		t.Fatalf("copy kind %s rcpt %s key %q holds the start: %v", c.Kind, c.Rcpt, safe.keys[0], string(c.Raw) == string(startMail))
	}
	f.sender.err = nil
	if res, err := f.relay.Handle(ctx, envFrom, ok, yes); err != nil || res != Replied {
		t.Fatalf("retry: %v %v", res, err)
	}
	found := false
	for _, k := range safe.delivered {
		found = found || k == safe.keys[0]
	}
	if !found {
		t.Fatalf("the held mail's copy was not removed: %v", safe.delivered)
	}
}

// A note to the owner goes out at most once a day per kind, in the
// background, and holds only what the caller wrote.
func TestNoteOwnerOncePerKind(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		f.relay.NoteOwner(ctx, "safe-full", "A copy could not be kept", "counts only")
	}
	f.relay.NoteOwner(ctx, "safe-gone", "Posts stopped", "counts only")
	f.relay.WaitNotes(ctx)
	if len(f.sender.out) != 2 {
		t.Fatalf("%d notes", len(f.sender.out))
	}
	for _, m := range f.sender.out {
		if m.rcpt != "owner@gmail.example" || m.from != "support@example.com" {
			t.Fatalf("note %s -> %s", m.from, m.rcpt)
		}
	}
}

// After WaitNotes no owner note starts, so shutting down can't race a new
// send.
func TestNoNoteOwnerAfterWaitNotes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.relay.WaitNotes(ctx)
	f.relay.NoteOwner(ctx, "safe-full", "A copy could not be kept", "counts only")
	f.relay.WaitNotes(ctx)
	if len(f.sender.out) != 0 {
		t.Fatalf("%d notes after shutdown", len(f.sender.out))
	}
}

// A note to the owner does not wait while another note holds the bounce
// note lock for its whole send.
func TestNoteOwnerDoesNotWaitForABounceNote(t *testing.T) {
	f := newFixture(t)
	f.relay.noteMu.Lock()
	done := make(chan struct{})
	go func() {
		f.relay.NoteOwner(context.Background(), "safe-full", "A copy could not be kept", "counts only")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("NoteOwner waited for the bounce note lock")
	}
	f.relay.noteMu.Unlock()
	f.relay.WaitNotes(context.Background())
}
