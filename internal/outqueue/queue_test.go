package outqueue

import (
	"context"
	"fmt"
	"net/textproto"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

type fakeSender struct {
	mu   sync.Mutex
	errs []error
}

func (f *fakeSender) Send(context.Context, string, string, []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.errs) == 0 {
		return nil
	}
	err := f.errs[0]
	f.errs = f.errs[1:]
	return err
}

type memStore struct {
	mu sync.Mutex
	m  map[string]*store.Queued
}

func (s *memStore) Enqueue(_ context.Context, from, rcpt string, raw []byte, lastErr string, next time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := rcpt
	s.m[id] = &store.Queued{ID: id, From: from, Rcpt: rcpt, Raw: raw, Created: next.Add(-FirstGap), Next: next, Tries: 1, LastError: lastErr}
	return id, nil
}
func (s *memStore) DueQueued(_ context.Context, t time.Time, _ int) ([]store.Queued, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Queued
	for _, q := range s.m {
		if !q.Next.After(t) {
			out = append(out, *q)
		}
	}
	return out, nil
}
func (s *memStore) Requeue(_ context.Context, id, lastErr string, next time.Time, notified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.m[id]
	q.Tries++
	q.Next, q.LastError, q.Notified = next, lastErr, notified
	return nil
}
func (s *memStore) Postpone(_ context.Context, id string, next time.Time, notified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id].Next, s.m[id].Notified = next, notified
	return nil
}
func (s *memStore) Dequeue(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}

var (
	busy    = &textproto.Error{Code: 421, Msg: "try later"}
	refused = &textproto.Error{Code: 550, Msg: "no such user"}
	noTLS   = fmt.Errorf("mx.example: %w", smtpout.ErrNoSTARTTLS)
)

func TestGap(t *testing.T) {
	for n, want := range map[int]time.Duration{1: 5 * time.Minute, 2: 30 * time.Minute, 3: time.Hour, 4: 2 * time.Hour, 5: 4 * time.Hour, 50: 4 * time.Hour} {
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
	var lateMu sync.Mutex
	q := &Queue{
		Next:  &fakeSender{errs: []error{busy, busy}},
		Store: st,
		Keep:  func(r string) bool { return r == "owner@mail.example" },
		Late: func(_ context.Context, m store.Queued, n Notice, _ error) {
			lateMu.Lock()
			defer lateMu.Unlock()
			late = append(late, m.Rcpt+map[Notice]string{Failed: " final", Delayed: " kept", StoppedKept: " stopped"}[n])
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
	if st.m["customer@x.example"].Tries != 2 || !st.m["customer@x.example"].Next.Equal(now.Add(30*time.Minute)) {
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

// RFC 5321 section 4.5.4.1: the retry timing must be configurable.
func TestTheRetryTimingIsASetting(t *testing.T) {
	q := &Queue{First: time.Minute, Max: 90 * time.Minute}
	for n, want := range map[int]time.Duration{1: time.Minute, 2: 30 * time.Minute, 3: time.Hour, 4: 90 * time.Minute, 9: 90 * time.Minute} {
		if got := q.gap(n); got != want {
			t.Errorf("gap(%d) = %v, want %v", n, got, want)
		}
	}
	q = &Queue{First: 45 * time.Minute}
	if got := q.gap(2); got != 45*time.Minute {
		t.Errorf("a first gap above 30 minutes is kept for the second: %v", got)
	}
}

// An owner's mail refused with a 5xx is not tried forever: the owner hears
// once, the copy stays, and the tries stop until aliaszero queue retry.
func TestARefusedOwnerMailStopsButIsKept(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	st := &memStore{m: map[string]*store.Queued{}}
	var late []Notice
	q := &Queue{
		Next:  &fakeSender{errs: []error{busy}},
		Store: st,
		Keep:  func(string) bool { return true },
		Late:  func(_ context.Context, _ store.Queued, n Notice, _ error) { late = append(late, n) },
		now:   func() time.Time { return now },
	}
	ctx := context.Background()
	q.Send(ctx, "a@example.com", "owner@mail.example", []byte("m"))
	now = now.Add(time.Hour)
	q.Next = &fakeSender{errs: []error{refused}}
	q.RunOnce(ctx)
	m := st.m["owner@mail.example"]
	if m == nil || !m.Next.Equal(Stopped) || !m.Notified {
		t.Fatalf("refused owner mail: %+v", m)
	}
	if len(late) != 1 || late[0] != StoppedKept {
		t.Fatalf("owner told %v, want one StoppedKept", late)
	}
	// Years later nothing is tried and nobody is told again.
	now = now.AddDate(5, 0, 0)
	q.Next = &fakeSender{errs: []error{refused}}
	if sent, _ := q.RunOnce(ctx); sent != 0 || len(late) != 1 {
		t.Fatalf("stopped mail tried again: %d %v", sent, late)
	}
}

type maybeDelivered struct{}

func (maybeDelivered) Error() string        { return "no answer after the end of data" }
func (maybeDelivered) MaybeDelivered() bool { return true }

// A send that may already have arrived waits at least the 30 minutes of
// RFC 5321 section 4.5.4.1 before the next try, not the short first gap.
func TestAMaybeDeliveredSendWaitsLonger(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	st := &memStore{m: map[string]*store.Queued{}}
	q := &Queue{Next: &fakeSender{errs: []error{maybeDelivered{}, maybeDelivered{}}}, Store: st, now: func() time.Time { return now }}
	if err := q.Send(context.Background(), "a@example.com", "r@x.example", []byte("m")); err != nil {
		t.Fatal(err)
	}
	if got := st.m["r@x.example"].Next.Sub(now); got < SecondGap {
		t.Fatalf("queued for %v, want at least %v", got, SecondGap)
	}
	now = now.Add(SecondGap)
	if _, err := q.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := st.m["r@x.example"].Next.Sub(now); got < SecondGap {
		t.Fatalf("requeued for %v, want at least %v", got, SecondGap)
	}
}

// A safe copy is offered the customer's mail the queue gives up on, and
// nothing else.
func TestGaveUpIsToldBeforeTheMailIsRemoved(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	st := &memStore{m: map[string]*store.Queued{}}
	var gave []string
	q := &Queue{
		Next:  &fakeSender{errs: []error{busy, busy, busy}},
		Store: st,
		Keep:  func(r string) bool { return r == "owner@mail.example" },
		GaveUp: func(_ context.Context, m store.Queued, err error) {
			if st.m[m.ID] == nil {
				t.Error("GaveUp was told after the mail left the queue")
			}
			gave = append(gave, m.Rcpt+" "+fmt.Sprint(Permanent(err)))
		},
		now: func() time.Time { return now },
	}
	ctx := context.Background()
	q.Send(ctx, "a@example.com", "customer@x.example", []byte("m"))
	q.Send(ctx, "a@example.com", "owner@mail.example", []byte("m"))
	q.Send(ctx, "a@example.com", "other@x.example", []byte("m"))
	// One is refused for good on its next try.
	now = now.Add(time.Hour)
	q.Next = &fakeSender{errs: []error{refused, busy, busy}}
	q.RunOnce(ctx)
	now = now.Add(5 * 24 * time.Hour)
	q.Next = &fakeSender{errs: []error{busy, busy, busy}}
	q.RunOnce(ctx)
	if len(gave) != 2 {
		t.Fatalf("told about %v", gave)
	}
	for _, g := range gave {
		if g == "owner@mail.example true" || g == "owner@mail.example false" {
			t.Fatal("the owner's kept mail was given up")
		}
	}
}
