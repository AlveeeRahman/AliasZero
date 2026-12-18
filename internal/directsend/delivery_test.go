package directsend

import (
	"context"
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
