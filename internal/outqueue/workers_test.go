package outqueue

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// funcSender sends with f.
type funcSender func(ctx context.Context, from, rcpt string, raw []byte) error

func (f funcSender) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	return f(ctx, from, rcpt, raw)
}

func dueStore(rcpts ...string) *memStore {
	st := &memStore{m: map[string]*store.Queued{}}
	past := time.Now().Add(-time.Minute)
	for _, r := range rcpts {
		st.m[r] = &store.Queued{ID: r, From: "a@example.com", Rcpt: r, Raw: []byte("m"), Created: past, Next: past, Tries: 1}
	}
	return st
}

func TestAFirstTryThatHangsIsQueued(t *testing.T) {
	st := &memStore{m: map[string]*store.Queued{}}
	hang := funcSender(func(ctx context.Context, _, _ string, _ []byte) error {
		<-ctx.Done()
		return ctx.Err()
	})
	q := &Queue{Next: hang, Store: st, FirstTry: 50 * time.Millisecond}
	start := time.Now()
	if err := q.Send(context.Background(), "a@example.com", "r@slow.example", []byte("m")); err != nil {
		t.Fatalf("a first try that runs out of time must be queued, not returned: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the first try was not cut short")
	}
	if st.m["r@slow.example"] == nil {
		t.Fatalf("the mail was not queued")
	}
}

func TestASlowDomainDoesNotHoldUpTheOthers(t *testing.T) {
	st := dueStore("a@slow.example", "b@fast.example", "c@other.example")
	release := make(chan struct{})
	var fastDone sync.WaitGroup
	fastDone.Add(2)
	send := funcSender(func(ctx context.Context, _, rcpt string, _ []byte) error {
		if strings.HasSuffix(rcpt, "@slow.example") {
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		}
		fastDone.Done()
		return nil
	})
	q := &Queue{Next: send, Store: st, Workers: 2}
	done := make(chan int)
	go func() {
		n, _ := q.RunOnce(context.Background())
		done <- n
	}()
	waited := make(chan struct{})
	go func() { fastDone.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("the other domains waited for the slow one")
	}
	close(release)
	if n := <-done; n != 3 {
		t.Fatalf("sent %d, want 3", n)
	}
}

func TestADomainThatDoesNotAnswerIsTriedOncePerRun(t *testing.T) {
	st := dueStore("a@dead.example", "b@dead.example", "c@dead.example", "d@up.example")
	var dead, up atomic.Int32
	send := funcSender(func(_ context.Context, _, rcpt string, _ []byte) error {
		if strings.HasSuffix(rcpt, "@dead.example") {
			dead.Add(1)
			return noTLS
		}
		up.Add(1)
		return nil
	})
	q := &Queue{Next: send, Store: st}
	n, err := q.RunOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("RunOnce = %d, %v", n, err)
	}
	if dead.Load() != 1 || up.Load() != 1 {
		t.Fatalf("connections: dead %d (want 1), up %d (want 1)", dead.Load(), up.Load())
	}
	tried := 0
	for _, r := range []string{"a@dead.example", "b@dead.example", "c@dead.example"} {
		m := st.m[r]
		if m == nil || !m.Next.After(time.Now()) {
			t.Fatalf("%s must wait for its next try: %+v", r, m)
		}
		tried += m.Tries - 1
	}
	if tried != 1 {
		t.Fatalf("only the mail that was tried counts a try, counted %d", tried)
	}
}

func TestAMailProblemDoesNotStopTheDomain(t *testing.T) {
	st := dueStore("a@ok.example", "b@ok.example")
	var calls atomic.Int32
	send := funcSender(func(context.Context, string, string, []byte) error {
		if calls.Add(1) == 1 {
			return errors.New("directsend: the sender address has no domain to sign for")
		}
		return nil
	})
	q := &Queue{Next: send, Store: st}
	if n, _ := q.RunOnce(context.Background()); n != 1 || calls.Load() != 2 {
		t.Fatalf("an error about one mail must not skip the next: sent %d, calls %d", n, calls.Load())
	}
}

func TestUnreachable(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{noTLS, true},
		{&net.OpError{Op: "dial", Err: errors.New("connection refused")}, true},
		{&net.DNSError{Err: "no such host", IsNotFound: true}, true},
		{context.DeadlineExceeded, true},
		{smtpout.TLSError{Err: errors.New("bad certificate")}, true},
		{busy, false},
		{fmt.Errorf("mx.example: %w", smtpout.SetupError{Err: busy}), true},
		{smtpout.SetupError{Err: refused}, false},
		{refused, false},
		{maybeDelivered{}, false},
		{errors.New("directsend: the sender address has no domain to sign for"), false},
	} {
		if got := Unreachable(c.err); got != c.want {
			t.Errorf("Unreachable(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestAnSMTPAnswerOnlyConcernsItsOwnMail(t *testing.T) {
	st := dueStore("a@busy.example", "b@busy.example")
	var calls atomic.Int32
	send := funcSender(func(_ context.Context, _, rcpt string, _ []byte) error {
		calls.Add(1)
		if rcpt == "a@busy.example" || rcpt == "b@busy.example" {
			if calls.Load() == 1 {
				return busy
			}
		}
		return nil
	})
	q := &Queue{Next: send, Store: st}
	n, err := q.RunOnce(context.Background())
	if err != nil || n != 1 || calls.Load() != 2 {
		t.Fatalf("RunOnce = %d, %v, calls %d: a 4xx for one mail must not stop the next", n, err, calls.Load())
	}
}

func TestAnOldMailIsSettledEvenWhenItsDomainIsSkipped(t *testing.T) {
	for _, kept := range []bool{false, true} {
		st := dueStore("a@dead.example", "b@dead.example", "c@dead.example")
		long := time.Now().Add(-5 * 24 * time.Hour)
		st.m["a@dead.example"].Created = long
		st.m["b@dead.example"].Created = long
		var mu sync.Mutex
		told := map[string]Notice{}
		q := &Queue{
			Next:  funcSender(func(context.Context, string, string, []byte) error { return noTLS }),
			Store: st,
			Keep:  func(string) bool { return kept },
			Late: func(_ context.Context, m store.Queued, o Notice, _ error) {
				mu.Lock()
				told[m.Rcpt] = o
				mu.Unlock()
			},
		}
		if _, err := q.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, r := range []string{"a@dead.example", "b@dead.example"} {
			want := Failed
			if kept {
				want = Delayed
				if m := st.m[r]; m == nil || !m.Notified {
					t.Fatalf("kept %s: the owner must be told it is late: %+v", r, m)
				}
			} else if st.m[r] != nil {
				t.Fatalf("%s is past its give-up age and must be bounced, not kept waiting", r)
			}
			if got, ok := told[r]; !ok || got != want {
				t.Fatalf("kept=%v %s: told %v (%v), want %v", kept, r, got, ok, want)
			}
		}
		if m := st.m["c@dead.example"]; m == nil || !m.Next.After(time.Now()) {
			t.Fatalf("the new mail must wait for its next try: %+v", m)
		}
		if kept {
			tries := 0
			for _, m := range st.m {
				tries += m.Tries - 1
			}
			if tries != 1 {
				t.Fatalf("only the mail that was tried counts a try, counted %d", tries)
			}
		}
	}
}

func TestXtextHasNoBareControlsAndNoHalfCharacters(t *testing.T) {
	if got := utf8AddrXtext("a\x01b@ü.example"); got != `a\x{FFFD}b@\x{FC}.example` {
		t.Fatalf("got %s", got)
	}
	long := strings.Repeat("a", 399) + "ü@x.example"
	if s := oneLine(long); len(s) != 399 {
		t.Fatalf("cut inside a character: %q", s[390:])
	}
	latin1 := "550 Empf\xe4nger unbekannt " + strings.Repeat("x", 450)
	if s := oneLine(latin1); len(s) != 400 {
		t.Fatalf("a bad byte early on cut the answer to %d bytes", len(s))
	}
}
