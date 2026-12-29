package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSafeCopyIndex(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s := open(t, path)
	made := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	id, err := NewSafeID()
	if err != nil || len(id) != 16 {
		t.Fatalf("id %q %v", id, err)
	}
	row := SafeCopy{ID: id, Kind: "forward", Reason: "waiting", Size: 5000, Created: made, Post: SafePostPending, PostNext: made, Content: "abc"}
	if err := s.AddSafeCopy(ctx, "mail one", "a@example.com", row); err != nil {
		t.Fatal(err)
	}
	// The same mail once more is a duplicate, never a second row.
	again := row
	again.ID = "other"
	if err := s.AddSafeCopy(ctx, "mail one", "a@example.com", again); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("second copy of one mail: %v", err)
	}
	got, err := s.SafeCopyFor(ctx, "mail one")
	if err != nil || got.ID != id || got.Tries != 1 || !got.Created.Equal(made) {
		t.Fatalf("SafeCopyFor: %+v %v", got, err)
	}
	if _, err := s.SafeCopyFor(ctx, "mail two"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown mail: %v", err)
	}
	if err := s.TouchSafeCopy(ctx, id, "refused", true); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.SafeCopyByID(ctx, id); got.Tries != 2 || got.Reason != "refused" || got.Size != 5000 || !got.MaybeSent {
		t.Fatalf("after touch: %+v", got)
	}
	// A send that may have arrived stays marked.
	s.TouchSafeCopy(ctx, id, "refused", false)
	if got, _ := s.SafeCopyByID(ctx, id); !got.MaybeSent || got.Tries != 3 {
		t.Fatalf("maybe sent cleared: %+v", got)
	}
	// The row ages with the copy's own time.
	if old, _ := s.SafeCopiesBefore(ctx, made.Add(time.Hour), 10); len(old) != 1 {
		t.Fatalf("before: %d", len(old))
	}
	if old, _ := s.SafeCopiesBefore(ctx, made, 10); len(old) != 0 {
		t.Fatalf("before its own time: %d", len(old))
	}
	if due, _ := s.DueSafePosts(ctx, made, 10); len(due) != 1 {
		t.Fatalf("due: %d", len(due))
	}
	if err := s.SetSafePost(ctx, id, SafePostDone, 1, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.DueSafePosts(ctx, made.Add(48*time.Hour), 10); len(due) != 0 {
		t.Fatalf("due after posted: %d", len(due))
	}
	n, b, oldest, err := s.SafeTotals(ctx)
	if err != nil || n != 1 || b != 5000 || !oldest.Equal(made) {
		t.Fatalf("totals %d %d %v %v", n, b, oldest, err)
	}
	if ok, err := s.SafeContentIs(ctx, id, "abc"); err != nil || !ok {
		t.Fatalf("content: %v %v", ok, err)
	}
	if ok, _ := s.SafeContentIs(ctx, id, "abd"); ok {
		t.Fatal("other content matched")
	}
	if n, _ := s.SafeCountSince(ctx, made); n != 1 {
		t.Fatalf("since: %d", n)
	}
	if err := s.SafeLocalGone(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, b, _, _ := s.SafeTotals(ctx); b != 0 {
		t.Fatalf("bytes after the file left: %d", b)
	}
	// Prune keeps the rows: only the keeper removes a row with its file.
	if _, err := s.Prune(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, path)
	if got, err := s.SafeCopyByID(ctx, id); err != nil || got.Post != SafePostDone {
		t.Fatalf("after reopen: %+v %v", got, err)
	}
	if err := s.DropSafeCopy(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SafeCopyByID(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after drop: %v", err)
	}
}

func TestSafeFitsSharesTheFolder(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	const max = 1000
	add := func(key, other string, size int64) {
		t.Helper()
		id, _ := NewSafeID()
		if err := s.AddSafeCopy(ctx, key, other, SafeCopy{ID: id, Kind: "forward", Reason: "waiting", Size: size}); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := s.SafeFits(ctx, "a@spam.example", 400, max); !ok {
		t.Fatal("an empty folder takes 400 of 1000")
	}
	add("1", "a@spam.example", 400)
	// A domain gets at most what is still free, so one sender can't fill it.
	if ok, _ := s.SafeFits(ctx, "b@spam.example", 300, max); ok {
		t.Fatal("spam.example would hold 700 of 1000 with 600 free")
	}
	if ok, _ := s.SafeFits(ctx, "c@mail.spam.example", 300, max); ok {
		t.Fatal("a subdomain counts toward the same share")
	}
	if ok, _ := s.SafeFits(ctx, "x@other.example", 300, max); !ok {
		t.Fatal("another domain still fits")
	}
	add("2", "x@other.example", 500)
	if ok, _ := s.SafeFits(ctx, "y@third.example", 200, max); ok {
		t.Fatal("only 100 bytes are left")
	}
}
