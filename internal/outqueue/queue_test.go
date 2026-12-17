package outqueue

import (
	"context"
	"errors"
	"net/textproto"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

type fakeSender struct{ errs []error }

func (f *fakeSender) Send(context.Context, string, string, []byte) error {
	if len(f.errs) == 0 {
		return nil
	}
	err := f.errs[0]
	f.errs = f.errs[1:]
	return err
}

type memStore struct{ m map[string]*store.Queued }

func (s *memStore) Enqueue(_ context.Context, from, rcpt string, raw []byte, lastErr string, next time.Time) (string, error) {
	id := rcpt
	s.m[id] = &store.Queued{ID: id, From: from, Rcpt: rcpt, Raw: raw, Created: next.Add(-FirstGap), Next: next, Tries: 1, LastError: lastErr}
	return id, nil
}
func (s *memStore) DueQueued(_ context.Context, t time.Time, _ int) ([]store.Queued, error) {
	var out []store.Queued
	for _, q := range s.m {
		if !q.Next.After(t) {
			out = append(out, *q)
		}
	}
	return out, nil
}
func (s *memStore) Requeue(_ context.Context, id, lastErr string, next time.Time, notified bool) error {
	q := s.m[id]
	q.Tries++
	q.Next, q.LastError, q.Notified = next, lastErr, notified
	return nil
}
func (s *memStore) Dequeue(_ context.Context, id string) error { delete(s.m, id); return nil }

var (
	busy    = &textproto.Error{Code: 421, Msg: "try later"}
	refused = &textproto.Error{Code: 550, Msg: "no such user"}
	noTLS   = errors.New("mx.example: no STARTTLS offered")
)

func TestGap(t *testing.T) {
	for n, want := range map[int]time.Duration{1: 5 * time.Minute, 2: 10 * time.Minute, 3: 20 * time.Minute, 7: 4 * time.Hour, 50: 4 * time.Hour} {
		if got := Gap(n); got != want {
			t.Errorf("Gap(%d) = %v, want %v", n, got, want)
		}
	}
}

func TestATemporaryFailureIsQueuedAndAPermanentOneIsNot(t *testing.T) {
	st := &memStore{m: map[string]*store.Queued{}}
	q := &Queue{Next: &fakeSender{errs: []error{noTLS, refused}}, Store: st}
	if err := q.Send(context.Background(), "a@example.com", "r@x.example", []byte("m")); err != nil || st.m["r@x.example"] == nil {
		t.Fatalf("no STARTTLS must wait in the queue, not fail or go out in clear: %v %v", err, st.m)
	}
	if err := q.Send(context.Background(), "a@example.com", "s@x.example", []byte("m")); !Permanent(err) || st.m["s@x.example"] != nil {
		t.Fatalf("a 5xx goes back to the relay to bounce: %v", err)
	}
}

func TestRetriesThenGivesUpAfterFourDaysButKeepsOwnerMail(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	st := &memStore{m: map[string]*store.Queued{}}
	var late []string
	q := &Queue{
		Next:  &fakeSender{errs: []error{busy, busy}},
		Store: st,
		Keep:  func(r string) bool { return r == "owner@mail.example" },
		Late: func(_ context.Context, m store.Queued, final bool, _ error) {
			late = append(late, m.Rcpt+map[bool]string{true: " final", false: " kept"}[final])
		},
		now: func() time.Time { return now },
	}
	ctx := context.Background()
	q.Send(ctx, "a@example.com", "customer@x.example", []byte("m"))
	q.Send(ctx, "a@example.com", "owner@mail.example", []byte("m"))
	if len(st.m) != 2 {
		t.Fatalf("both queued: %v", st.m)
	}

	// A day later both still fail for now and are tried again later.
	now = now.Add(24 * time.Hour)
	q.Next = &fakeSender{errs: []error{busy, busy}}
	if sent, err := q.RunOnce(ctx); err != nil || sent != 0 || len(st.m) != 2 || len(late) != 0 {
		t.Fatalf("day 1: %d %v %v %v", sent, err, st.m, late)
	}
	if st.m["customer@x.example"].Tries != 2 || !st.m["customer@x.example"].Next.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("back-off: %+v", st.m["customer@x.example"])
	}

	// After 4 days the customer's mail is given up, the owner's is kept.
	now = now.Add(4 * 24 * time.Hour)
	q.Next = &fakeSender{errs: []error{busy, busy}}
	q.RunOnce(ctx)
	if st.m["customer@x.example"] != nil || st.m["owner@mail.example"] == nil || !st.m["owner@mail.example"].Notified {
		t.Fatalf("after 4 days: %v", st.m)
	}
	if len(late) != 2 {
		t.Fatalf("owners told twice (one give-up, one kept): %v", late)
	}

	// The owner is told only once, and the kept mail goes out when it can.
	now = now.Add(MaxGap)
	q.Next = &fakeSender{errs: []error{busy}}
	q.RunOnce(ctx)
	if len(late) != 2 || st.m["owner@mail.example"] == nil {
		t.Fatalf("told again: %v", late)
	}
	now = now.Add(MaxGap)
	q.Next = &fakeSender{}
	if sent, _ := q.RunOnce(ctx); sent != 1 || len(st.m) != 0 {
		t.Fatalf("kept mail should go out: %d %v", sent, st.m)
	}
}
