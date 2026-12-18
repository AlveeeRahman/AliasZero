package directsend

import (
	"context"
	"errors"
	"net/textproto"
	"testing"
)

// The first MX takes the message and then drops the connection on QUIT. The
// message is delivered, so the second MX must not get a copy.
func TestNoSecondCopyWhenQuitFails(t *testing.T) {
	cert, _ := testCert(t)
	a := newMX(t, cert, &mx{starttls: true, dropQuit: true})
	b := newMX(t, cert, &mx{starttls: true})
	if err := twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatalf("the first MX took the message, but Send failed: %v", err)
	}
	a.mu.Lock()
	b.mu.Lock()
	defer a.mu.Unlock()
	defer b.mu.Unlock()
	if a.takes != 1 || b.takes != 0 {
		t.Fatalf("copies delivered: first MX %d, second MX %d, want 1 and 0", a.takes, b.takes)
	}
}

// The first MX reads the whole message and then drops the connection
// without an answer. It may have taken the message, so the second MX must
// not get a copy, and the error stays temporary for the queue.
func TestNoNextMXAfterTheDot(t *testing.T) {
	cert, _ := testCert(t)
	a := newMX(t, cert, &mx{starttls: true, dropDot: true})
	b := newMX(t, cert, &mx{starttls: true})
	err := twoMX(a, b).Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var md interface{ MaybeDelivered() bool }
	if err == nil || !errors.As(err, &md) || !md.MaybeDelivered() {
		t.Fatalf("want a maybe-delivered error, got %v", err)
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		t.Fatalf("the error must stay temporary: %v", err)
	}
	if _, ok := b.received(); ok {
		t.Fatal("the second MX got a copy after the first may have taken the message")
	}
}
