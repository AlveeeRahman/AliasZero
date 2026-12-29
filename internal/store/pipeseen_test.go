package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSealedListSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s := open(t, path)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	id := sha256.Sum256([]byte("sealed one"))
	until := now.Add(7*24*time.Hour + time.Hour)
	if st, err := s.ClaimSealed(ctx, id, "a@sender.example", until, now); err != nil || st != "" {
		t.Fatalf("first claim: %q %v", st, err)
	}
	// A second copy while the first is still handled waits.
	if st, err := s.ClaimSealed(ctx, id, "a@sender.example", until, now.Add(time.Minute)); err != nil || st != SealedTaken {
		t.Fatalf("copy during handling: %q %v", st, err)
	}
	if err := s.FinishSealed(ctx, id); err != nil {
		t.Fatal(err)
	}
	s.Close()
	// A restart: the list is still there.
	s = open(t, path)
	defer s.Close()
	if st, err := s.ClaimSealed(ctx, id, "a@sender.example", until, now.Add(3*24*time.Hour)); err != nil || st != SealedDone {
		t.Fatalf("after reopen: %q %v", st, err)
	}
	// Past its time the row is not needed and the mail may be claimed. The
	// opener refuses such mail by its age before it gets here.
	if st, err := s.ClaimSealed(ctx, id, "a@sender.example", until.Add(time.Hour), until.Add(time.Minute)); err != nil || st != "" {
		t.Fatalf("after until: %q %v", st, err)
	}
}

func TestSealedReleaseAndTakeover(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	defer s.Close()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	until := now.Add(48 * time.Hour)
	a := sha256.Sum256([]byte("a"))
	if st, _ := s.ClaimSealed(ctx, a, "a@sender.example", until, now); st != "" {
		t.Fatal("claim a")
	}
	// A temporary failure gives the claim back, so the retry goes through.
	if err := s.ReleaseSealed(ctx, a); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ClaimSealed(ctx, a, "a@sender.example", until, now); st != "" {
		t.Fatalf("retry after release: %q", st)
	}
	// A claim left by a run that stopped is taken over after SealedTakeover.
	if st, _ := s.ClaimSealed(ctx, a, "a@sender.example", until, now.Add(SealedTakeover-time.Second)); st != SealedTaken {
		t.Fatalf("before takeover: %q", st)
	}
	if st, _ := s.ClaimSealed(ctx, a, "a@sender.example", until, now.Add(SealedTakeover+time.Second)); st != "" {
		t.Fatalf("takeover: %q", st)
	}
	// Release never removes a row that is done.
	if err := s.FinishSealed(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseSealed(ctx, a); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ClaimSealed(ctx, a, "a@sender.example", until, now.Add(time.Hour)); st != SealedDone {
		t.Fatalf("done row released: %q", st)
	}
}

func TestSealedListNeverDropsLiveRows(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	defer s.Close()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	// Fill the table up to the cap by hand: one live row and the rest
	// past their time.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := now.Add(-time.Hour).UTC().Format(stamp)
	for i := 0; i < SealedMax-1; i++ {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pipe_seen (key, state, until, taken_at) VALUES (?, 'done', ?, ?)`, "old"+itoa(i), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	live := sha256.Sum256([]byte("live"))
	if st, err := s.ClaimSealed(ctx, live, "a@sender.example", now.Add(time.Hour), now); err != nil || st != "" {
		t.Fatalf("claim under the cap: %q %v", st, err)
	}
	// At the cap the rows past their time go, the live one stays.
	next := sha256.Sum256([]byte("next"))
	if st, err := s.ClaimSealed(ctx, next, "a@sender.example", now.Add(time.Hour), now); err != nil || st != "" {
		t.Fatalf("claim at the cap: %q %v", st, err)
	}
	if n, _ := s.SealedCount(ctx); n != 2 {
		t.Fatalf("rows after cleanup: %d", n)
	}
	if st, _ := s.ClaimSealed(ctx, live, "a@sender.example", now.Add(time.Hour), now.Add(time.Minute)); st != SealedTaken {
		t.Fatalf("live row lost: %q", st)
	}
	// All rows live and the list full: new sealed mail waits.
	tx, _ = s.db.BeginTx(ctx, nil)
	later := now.Add(time.Hour).UTC().Format(stamp)
	for i := 0; i < SealedMax-2; i++ {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pipe_seen (key, state, until, taken_at) VALUES (?, 'done', ?, ?)`, "live"+itoa(i), later, later); err != nil {
			t.Fatal(err)
		}
	}
	tx.Commit()
	extra := sha256.Sum256([]byte("extra"))
	if _, err := s.ClaimSealed(ctx, extra, "a@sender.example", now.Add(time.Hour), now); !errors.Is(err, ErrSealedListFull) {
		t.Fatalf("full list: %v", err)
	}
	if st, _ := s.ClaimSealed(ctx, live, "a@sender.example", now.Add(time.Hour), now.Add(time.Minute)); st != SealedTaken {
		t.Fatalf("live row lost when full: %q", st)
	}
}

func TestSealedPrune(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	defer s.Close()
	now := time.Now().UTC()
	gone := sha256.Sum256([]byte("gone"))
	kept := sha256.Sum256([]byte("kept"))
	s.ClaimSealed(ctx, gone, "a@sender.example", now.Add(-time.Minute), now.Add(-2*time.Minute))
	s.ClaimSealed(ctx, kept, "a@sender.example", now.Add(time.Hour), now)
	if _, err := s.Prune(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.SealedCount(ctx); n != 1 {
		t.Fatalf("rows after prune: %d", n)
	}
}

func itoa(i int) string {
	b := []byte{}
	for {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
		if i == 0 {
			return string(b)
		}
	}
}

// One sender domain may hold at most as many rows as are still free, so it
// can't fill the list for everyone else.
func TestSealedListShare(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour).UTC().Format(stamp)
	spam := s.shareKey("x@spam.example")
	tx, _ := s.db.BeginTx(ctx, nil)
	for i := 0; i < SealedMax/2; i++ {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pipe_seen (key, state, until, taken_at, domain_key) VALUES (?, 'done', ?, ?, ?)`, "s"+itoa(i), later, later, spam); err != nil {
			t.Fatal(err)
		}
	}
	tx.Commit()
	if _, err := s.ClaimSealed(ctx, sha256.Sum256([]byte("one more")), "y@mail.spam.example", now.Add(time.Hour), now); !errors.Is(err, ErrSealedListFull) {
		t.Fatalf("spam.example past its share: %v", err)
	}
	if st, err := s.ClaimSealed(ctx, sha256.Sum256([]byte("other")), "a@peer.example", now.Add(time.Hour), now); err != nil || st != "" {
		t.Fatalf("another domain: %q %v", st, err)
	}
}
