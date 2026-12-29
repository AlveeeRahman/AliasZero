package pipe

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

func replayStore(t *testing.T, path string) *store.Store {
	t.Helper()
	k, err := seal.ParseKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	sl, err := seal.New(k)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path, sl)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// The list of opened sealed mail is in the database, so a copy that comes
// again after a restart is dropped by the list itself.
func TestReplayListSurvivesRestart(t *testing.T) {
	now := t0
	s, out, o, got := openerPair(t, &now)
	path := filepath.Join(t.TempDir(), "r.db")
	st := replayStore(t, path)
	o.Replay = st
	if err := s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg)); err != nil {
		t.Fatal(err)
	}
	sealed := out.raw
	if res, err := o.Handle(context.Background(), "x", "you@b.example", sealed); err != nil || res == relay.Dropped {
		t.Fatalf("first: %v %v", res, err)
	}
	st.Close()
	// The service restarts: a new opener with a fresh memory and the same
	// database.
	st = replayStore(t, path)
	defer st.Close()
	_, _, o2, _ := openerPair(t, &now)
	o2.Keys, o2.Resolver, o2.Next, o2.Replay = o.Keys, o.Resolver, o.Next, st
	got.raw = nil
	now = now.Add(2 * 24 * time.Hour)
	res, err := o2.Handle(context.Background(), "x", "you@b.example", sealed)
	if err != nil || res != relay.Dropped || got.raw != nil {
		t.Fatalf("after restart: %v %v, handed on %v", res, err, got.raw != nil)
	}
}

type blockOnce struct {
	capture
	in, out chan struct{}
}

func (b *blockOnce) Handle(ctx context.Context, from, rcpt string, raw []byte) (relay.Result, error) {
	if b.in != nil {
		in := b.in
		b.in = nil
		close(in)
		<-b.out
	}
	return b.capture.Handle(ctx, from, rcpt, raw)
}

// Two copies of the same sealed mail at the same moment: the second waits
// instead of being handed on as well.
func TestSecondCopyWhileFirstIsHandledWaits(t *testing.T) {
	now := t0
	s, out, o, _ := openerPair(t, &now)
	st := replayStore(t, filepath.Join(t.TempDir(), "r.db"))
	defer st.Close()
	o.Replay = st
	b := &blockOnce{in: make(chan struct{}), out: make(chan struct{})}
	o.Next = b
	s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	sealed := out.raw
	started := b.in
	done := make(chan error, 1)
	go func() {
		_, err := o.Handle(context.Background(), "x", "you@b.example", sealed)
		done <- err
	}()
	<-started
	if _, err := o.Handle(context.Background(), "x", "you@b.example", sealed); !errors.Is(err, relay.ErrInFlight) {
		t.Fatalf("second copy: %v", err)
	}
	close(b.out)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if res, err := o.Handle(context.Background(), "x", "you@b.example", sealed); err != nil || res != relay.Dropped {
		t.Fatalf("retry of the second copy: %v %v", res, err)
	}
}

// The in-memory list keeps the same rules for an opener without a store.
func TestMemoryListKeepsTheSameRules(t *testing.T) {
	var m memReplay
	ctx := context.Background()
	id := [32]byte{1}
	until := t0.Add(time.Hour)
	if st, _ := m.ClaimSealed(ctx, id, "a@sender.example", until, t0); st != "" {
		t.Fatal("first claim")
	}
	if st, _ := m.ClaimSealed(ctx, id, "a@sender.example", until, t0); st != store.SealedTaken {
		t.Fatal("taken")
	}
	m.ReleaseSealed(ctx, id)
	if st, _ := m.ClaimSealed(ctx, id, "a@sender.example", until, t0); st != "" {
		t.Fatal("after release")
	}
	m.FinishSealed(ctx, id)
	m.ReleaseSealed(ctx, id)
	if st, _ := m.ClaimSealed(ctx, id, "a@sender.example", until, t0); st != store.SealedDone {
		t.Fatal("done kept")
	}
}

type dropAll struct{ n int }

func (d *dropAll) Handle(context.Context, string, string, []byte) (relay.Result, error) {
	d.n++
	return relay.Dropped, nil
}

// Sealed mail the relay drops (a loop, a blocked sender, a report) keeps no
// row, so mail that counts against no limit can't fill the list. A copy of
// it is dropped again by the relay.
func TestDroppedSealedMailKeepsNoRow(t *testing.T) {
	now := t0
	s, out, o, _ := openerPair(t, &now)
	st := replayStore(t, filepath.Join(t.TempDir(), "r.db"))
	defer st.Close()
	o.Replay = st
	d := &dropAll{}
	o.Next = d
	s.Send(context.Background(), "sam@a.example", "you@b.example", []byte(innerMsg))
	for i := 0; i < 2; i++ {
		if res, err := o.Handle(context.Background(), "x", "you@b.example", out.raw); err != nil || res != relay.Dropped {
			t.Fatalf("try %d: %v %v", i, res, err)
		}
	}
	if n, _ := st.SealedCount(context.Background()); n != 0 || d.n != 2 {
		t.Fatalf("rows %d, relay saw %d", n, d.n)
	}
}
