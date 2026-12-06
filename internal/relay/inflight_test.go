package relay

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// slowSender holds the first send until release is closed.
type slowSender struct {
	mu      sync.Mutex
	calls   int
	entered chan struct{}
	release chan struct{}
}

func (s *slowSender) Send(context.Context, string, string, []byte) error {
	s.mu.Lock()
	s.calls++
	first := s.calls == 1
	s.mu.Unlock()
	if first {
		close(s.entered)
		<-s.release
	}
	return nil
}

// The Worker stops waiting after a while, and the sending server retries.
// A retry that arrives while the first send is still under way must not be
// sent a second time: it is told to try again, and the try after the first
// send finished is seen as a duplicate.
func TestARetryDuringASlowSendIsNotSentTwice(t *testing.T) {
	f := newFixture(t)
	slow := &slowSender{entered: make(chan struct{}), release: make(chan struct{})}
	f.relay.send = slow
	raw := []byte(crlf(customerMail))

	done := make(chan error, 1)
	go func() {
		_, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw)
		done <- err
	}()
	<-slow.entered

	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); !errors.Is(err, ErrInFlight) {
		t.Fatalf("retry during the send: got %v, want ErrInFlight", err)
	}
	close(slow.release)
	if err := <-done; err != nil {
		t.Fatalf("first send: %v", err)
	}
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw)
	if err != nil || res != Dropped {
		t.Fatalf("retry after the send: got %v %v, want dropped as a duplicate", res, err)
	}
	if slow.calls != 1 {
		t.Fatalf("sent %d times, want 1", slow.calls)
	}
}
