package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"strings"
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
	if err := s.AddSafeCopy(ctx, "mail one", proven("a@example.com"), row); err != nil {
		t.Fatal(err)
	}
	// The same mail once more is a duplicate, never a second row.
	again := row
	again.ID = "other"
	if err := s.AddSafeCopy(ctx, "mail one", proven("a@example.com"), again); !errors.Is(err, ErrDuplicate) {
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
	const max = 10000
	add := func(other string, size int64) string {
		t.Helper()
		id, _ := NewSafeID()
		if err := s.AddSafeCopy(ctx, id, proven(other), SafeCopy{ID: id, Kind: "forward", Reason: "waiting", Size: size}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	room := func(other string, size int64) SafeRoom {
		t.Helper()
		r, err := s.SafeFits(ctx, proven(other), size, max)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	fits := func(other string, size int64) bool { t.Helper(); return room(other, size) == SafeRoomOK }
	// An address's first copy may be large, up to half of what is free.
	if !fits("big@one.example", 5000) {
		t.Fatal("a first large copy does not fit")
	}
	if r := room("big@one.example", 5001); r != SafeRoomSender {
		t.Fatalf("a first copy over half of what is free: %v", r)
	}
	add("a@spam.example", 900)
	// After that one address holds at most a tenth of the folder.
	if r := room("A@spam.example", 200); r != SafeRoomSender {
		t.Fatalf("one address past its tenth: %v", r)
	}
	// A domain gets at most what is still free, subdomains included.
	for _, a := range []string{"b@spam.example", "c@mail.spam.example", "d@spam.example", "e@spam.example", "f@spam.example"} {
		if !fits(a, 900) {
			t.Fatalf("%s within the domain's share", a)
		}
		add(a, 900)
	}
	if r := room("g@spam.example", 900); r != SafeRoomDomain {
		t.Fatalf("spam.example past its share: %v", r)
	}
	if !fits("x@other.example", 900) {
		t.Fatal("another domain still fits")
	}
	if r := room("x@other.example", 4700); r != SafeRoomFull {
		t.Fatalf("past the limit: %v", r)
	}
}

// A copy whose file was posted away still counts a little, so the rows stay
// bounded.
func TestSafePostedCopiesStillCount(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	const max = 1 << 20
	id, _ := NewSafeID()
	s.AddSafeCopy(ctx, id, proven("a@x.example"), SafeCopy{ID: id, Kind: "forward", Reason: "waiting", Size: 90000})
	if err := s.SafeLocalGone(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, b, _, _ := s.SafeTotals(ctx); b != 0 {
		t.Fatalf("bytes here %d", b)
	}
	if r, _ := s.SafeFits(ctx, proven("a@x.example"), max/10-SafePostedSize, max); r != SafeRoomOK {
		t.Fatal("the posted copy counts more than SafePostedSize")
	}
	if r, _ := s.SafeFits(ctx, proven("a@x.example"), max/10-SafePostedSize+1, max); r != SafeRoomSender {
		t.Fatal("the posted copy counts nothing")
	}
	if c, _ := s.SafeCopyByID(ctx, id); c.Here {
		t.Fatal("still here")
	}
}

// A database made by a first test build of 2.2.3 had these tables without
// the later columns. Opening it adds them.
func TestSafeTablesGetTheirNewColumns(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	s := open(t, path)
	for _, q := range []string{
		`DROP TABLE pipe_seen`, `DROP TABLE safe_copies`,
		`CREATE TABLE pipe_seen (key TEXT PRIMARY KEY, state TEXT NOT NULL, until TEXT NOT NULL, taken_at TEXT NOT NULL)`,
		`CREATE TABLE safe_copies (id TEXT PRIMARY KEY, mail_key TEXT NOT NULL UNIQUE, domain_key TEXT NOT NULL, kind TEXT NOT NULL, reason TEXT NOT NULL, size INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 1, post TEXT NOT NULL DEFAULT '', post_tries INTEGER NOT NULL DEFAULT 0, post_next TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO safe_copies (id, mail_key, domain_key, kind, reason, size, created_at, updated_at) VALUES ('0123456789abcdef', 'old', '', 'forward', 'waiting', 0, '', '')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, path)
	if c, err := s.SafeCopyByID(ctx, "0123456789abcdef"); err != nil || c.Here {
		t.Fatalf("an old posted copy is still here: %+v %v", c, err)
	}
	id, _ := NewSafeID()
	if err := s.AddSafeCopy(ctx, "k", proven("a@x.example"), SafeCopy{ID: id, Kind: "forward", Reason: "waiting", Size: 10, MaybeSent: true}); err != nil {
		t.Fatal(err)
	}
	if c, err := s.SafeCopyFor(ctx, "k"); err != nil || !c.MaybeSent || !c.Here {
		t.Fatalf("%+v %v", c, err)
	}
	if st, err := s.ClaimSealed(ctx, sha256.Sum256([]byte("x")), "a@x.example", time.Now().Add(time.Hour), time.Now()); err != nil || st != "" {
		t.Fatalf("claim: %q %v", st, err)
	}
}

// Opening the database takes no write lock when there is nothing to fix,
// so a command can open it while a long write runs.
func TestOpenTakesNoWriteLock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s := open(t, path)
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(ctx, `ROLLBACK`)
	start := time.Now()
	s2 := open(t, path)
	s2.Close()
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("open waited %v for the write lock", d)
	}
}

// proven is the share of a sender whose mail proved its address's domain.
func proven(addr string) SafeShare {
	return SafeShare{Addr: addr, Domain: addr[strings.LastIndexByte(addr, '@')+1:]}
}
