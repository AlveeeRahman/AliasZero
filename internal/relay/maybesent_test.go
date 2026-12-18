package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// lostAnswer is the sending service taking the whole message and then the
// connection dropping before its answer to the final dot: the copy is
// delivered, but the relay sees an error that says it may have arrived.
type lostAnswer struct{ fakeSender }

type afterDot struct{}

func (afterDot) Error() string        { return "connection lost after the final dot" }
func (afterDot) MaybeDelivered() bool { return true }

func (l *lostAnswer) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	_ = l.fakeSender.Send(ctx, from, rcpt, raw)
	return afterDot{}
}

func (f *fixture) copiesTo(rcpt string) int {
	n := 0
	for _, s := range f.sender.out {
		if s.rcpt == rcpt {
			n++
		}
	}
	return n
}

// checkHeld sends once through a service that loses its answer, then
// retries as the Worker and the sending server do. Within MaybeSentHold the
// retry must not send a second copy. After it, the retry goes out.
func checkHeld(t *testing.T, f *fixture, rcpt string, send func() (Result, error)) {
	t.Helper()
	real := f.relay.send
	lost := &lostAnswer{}
	f.relay.send = lost
	if _, err := send(); err == nil {
		t.Fatal("first send: want an error, the answer was lost")
	}
	if len(lost.out) != 1 {
		t.Fatalf("first send made %d copies", len(lost.out))
	}
	f.relay.send = real
	before := f.copiesTo(rcpt)
	for _, d := range []time.Duration{time.Minute, 5 * time.Minute, 29 * time.Minute} {
		f.at(d)
		if _, err := send(); !errors.Is(err, ErrInFlight) {
			t.Fatalf("retry after %v: got %v, want ErrInFlight", d, err)
		}
	}
	if got := f.copiesTo(rcpt) - before; got != 0 {
		t.Fatalf("%d more copies within %v of a send that may have arrived, want none", got, MaybeSentHold)
	}
	f.at(31 * time.Minute)
	if _, err := send(); err != nil {
		t.Fatalf("retry after the hold: %v", err)
	}
	if got := f.copiesTo(rcpt) - before; got != 1 {
		t.Fatalf("retry after the hold sent %d copies, want 1", got)
	}
}

func TestAReplyWhoseAnswerWasLostIsNotSentAgainAtOnce(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	raw := f.sign(t, ownerReply(token))
	checkHeld(t, f, "jane@customer.example", func() (Result, error) { return f.reply(t, token, raw) })
}

func TestAStartWhoseAnswerWasLostIsNotSentAgainAtOnce(t *testing.T) {
	f := newFixture(t)
	to := StartAddress("reply+", "example.com", "dan@dan.example")
	raw := f.sign(t, ownerStartMail(to))
	checkHeld(t, f, "dan@dan.example", func() (Result, error) {
		return f.relay.Handle(context.Background(), envFrom, to, raw)
	})
}

func TestAForwardWhoseAnswerWasLostIsNotSentAgainAtOnce(t *testing.T) {
	f := newFixture(t)
	raw := []byte(crlf(customerMail))
	checkHeld(t, f, "owner@gmail.example", func() (Result, error) {
		return f.relay.Handle(context.Background(), envFrom, "support@example.com", raw)
	})
}

// A send that failed for another reason is not held: the retry goes out at
// once, as before.
func TestAnOrdinaryFailureIsRetriedAtOnce(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	raw := f.sign(t, ownerReply(token))
	f.sender.err = errors.New("connection refused")
	if _, err := f.reply(t, token, raw); err == nil {
		t.Fatal("want an error")
	}
	f.sender.err = nil
	f.at(time.Minute)
	if res, err := f.reply(t, token, raw); err != nil || res != Replied {
		t.Fatalf("retry: %v %v", res, err)
	}
	if n := f.copiesTo("jane@customer.example"); n != 1 {
		t.Fatalf("%d copies, want 1", n)
	}
}

// The relay knows the sending service's error only through its method, so
// check that the real type still has it, wrapped as the senders wrap it.
func TestSMTPAfterDataErrorCountsAsMaybeDelivered(t *testing.T) {
	err := fmt.Errorf("send: %w", smtpout.AfterDataError{Err: io.ErrUnexpectedEOF})
	if !maybeDelivered(err) {
		t.Fatal("smtpout.AfterDataError is not seen as maybe delivered")
	}
	if maybeDelivered(io.ErrUnexpectedEOF) {
		t.Fatal("a plain error is seen as maybe delivered")
	}
}
