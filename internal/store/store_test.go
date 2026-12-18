package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
)

func sealer(t *testing.T) *seal.Sealer {
	t.Helper()
	k, err := seal.ParseKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	s, err := seal.New(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func open(t *testing.T, path string) *Store {
	t.Helper()
	st, err := Open(path, sealer(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestRoundTripAndNothingReadableOnDisk(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st := open(t, path)
	th := Thread{Token: "abcdefghijklmnopqrst", Alias: "Support <support@example.com>", CustomerName: "Jane Customer", CustomerAddr: "Jane@Customer.example"}
	if err := st.CreateThread(ctx, th); err != nil {
		t.Fatal(err)
	}
	if err := st.AddMessage(ctx, th.Token, "<in-1@customer.example>", "<in-1@customer.example>"); err != nil {
		t.Fatal(err)
	}
	got, err := st.Thread(ctx, th.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.CustomerAddr != "jane@customer.example" || got.CustomerName != "Jane Customer" || got.Status != StatusOpen || got.Messages != 1 {
		t.Fatalf("got %+v", got)
	}
	tok, out, err := st.Lookup(ctx, "<in-1@customer.example>")
	if err != nil || tok != th.Token || out != "<in-1@customer.example>" {
		t.Fatalf("lookup %q %q %v", tok, out, err)
	}
	if l, err := st.LatestThread(ctx, th.Alias, "JANE@customer.example"); err != nil || l != th.Token {
		t.Fatalf("latest %q %v", l, err)
	}
	st.Close()
	var all []byte
	for _, f := range []string{path, path + "-wal"} {
		b, _ := os.ReadFile(f)
		all = append(all, b...)
	}
	for _, secret := range []string{"jane@customer.example", "Jane Customer", th.Token, "in-1@customer.example"} {
		if bytes.Contains(bytes.ToLower(all), bytes.ToLower([]byte(secret))) {
			t.Errorf("%q is readable in the database file", secret)
		}
	}
}

func TestWrongKeyIsRefused(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st := open(t, path)
	_ = st.CreateThread(ctx, Thread{Token: "tok", Alias: "a@b", CustomerName: "n", CustomerAddr: "c@d"})
	st.Close()
	other, _ := seal.ParseKey("ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	s2, _ := seal.New(other)
	if st2, err := Open(path, s2); !errors.Is(err, ErrWrongKey) {
		if st2 != nil {
			st2.Close()
		}
		t.Fatalf("want ErrWrongKey at open, got %v", err)
	}
}

func TestRevokeHidesTheThreadFromNewMail(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "a.db"))
	_ = st.CreateThread(ctx, Thread{Token: "tok1", Alias: "a", CustomerName: "n", CustomerAddr: "c@d"})
	list, _ := st.List(ctx, 10)
	if len(list) != 1 {
		t.Fatal(list)
	}
	if _, err := st.SetStatus(ctx, "abc", StatusRevoked); err == nil {
		t.Fatal("short id accepted")
	}
	got, err := st.SetStatus(ctx, list[0].ID[:8], StatusRevoked)
	if err != nil || got.Status != StatusRevoked || got.RevokedAt.IsZero() {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := st.LatestThread(ctx, "a", "c@d"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked thread still offered: %v", err)
	}
	if got, _ := st.SetStatus(ctx, list[0].ID, StatusOpen); got.Status != StatusOpen {
		t.Fatal("reopen failed")
	}
	if n, _ := st.RevokeCustomer(ctx, "C@D"); n != 1 {
		t.Fatalf("revoke customer %d", n)
	}
}

func TestFirstTimeEventsAndKeys(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "a.db"))
	if ok, _ := st.FirstTime(ctx, "k"); !ok {
		t.Fatal("first")
	}
	if ok, _ := st.FirstTime(ctx, "k"); ok {
		t.Fatal("second time reported as new")
	}
	for i := 0; i < 3; i++ {
		_ = st.AddEvent(ctx, "in", "x")
	}
	_ = st.AddEvent(ctx, "in", "y")
	if n, _ := st.CountEvents(ctx, "in", "x", time.Now().Add(-time.Hour)); n != 3 {
		t.Fatalf("count %d", n)
	}
	if n, _ := st.CountEvents(ctx, "in", "", time.Now().Add(-time.Hour)); n != 4 {
		t.Fatalf("count all %d", n)
	}
	if err := st.PutKey(ctx, "C@D", "wkd", "ARMORED"); err != nil {
		t.Fatal(err)
	}
	src, k, _, err := st.Key(ctx, "c@d")
	if err != nil || src != "wkd" || k != "ARMORED" {
		t.Fatalf("%q %q %v", src, k, err)
	}
}

func TestVersionOneDatabaseIsConverted(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE threads (token TEXT PRIMARY KEY, alias TEXT NOT NULL, customer_name TEXT NOT NULL, customer_addr TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE messages (message_id TEXT PRIMARY KEY, outward_id TEXT NOT NULL, token TEXT NOT NULL REFERENCES threads(token) ON DELETE CASCADE, created_at TEXT NOT NULL)`,
		`CREATE INDEX messages_outward ON messages(outward_id)`,
		`CREATE INDEX messages_token ON messages(token, created_at)`,
		`INSERT INTO threads VALUES ('oldtoken', 'Support <s@x>', 'Bob', 'bob@y.example', '2026-01-01T00:00:00.000000000Z', '2026-01-02T00:00:00.000000000Z')`,
		`INSERT INTO messages VALUES ('<m1@y>', '<m1@y>', 'oldtoken', '2026-01-01T00:00:00.000000000Z')`,
		`INSERT INTO messages VALUES ('<owner@gmail>', '<out@x>', 'oldtoken', '2026-01-02T00:00:00.000000000Z')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	db.Close()
	st := open(t, path)
	th, err := st.Thread(ctx, "oldtoken")
	if err != nil || th.CustomerAddr != "bob@y.example" || th.Messages != 2 {
		t.Fatalf("%+v %v", th, err)
	}
	if tok, out, err := st.Lookup(ctx, "<owner@gmail>"); err != nil || tok != "oldtoken" || out != "<out@x>" {
		t.Fatalf("%q %q %v", tok, out, err)
	}
	if last, _ := st.LastOutwardID(ctx, "oldtoken"); last != "<out@x>" {
		t.Fatalf("last %q", last)
	}
}

// A held start can be claimed by one confirmation only, keeps the held mail
// sealed, and drops it once sent.
func TestHeldStartIsClaimedOnceAndDropsTheMailWhenSent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "h.db")
	st := open(t, path)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	raw := []byte("From: owner@mail.example\r\nSubject: a private subject\r\n\r\nprivate body\r\n")
	h := HeldStart{Token: "tok", MailID: "<m1@mail.example>", Owner: "Owner@Mail.example", Customer: "dan@dan.example",
		Rcpt: "reply+new.dan=dan.example@example.com", Raw: raw, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
	if err := st.Hold(ctx, h); err != nil {
		t.Fatal(err)
	}
	got, err := st.Held(ctx, "tok")
	if err != nil || got.Owner != "owner@mail.example" || got.Status != HeldPending || !bytes.Equal(got.Raw, raw) {
		t.Fatalf("%+v %v", got, err)
	}
	if byMail, err := st.HeldForMail(ctx, "<m1@mail.example>"); err != nil || byMail.Customer != "dan@dan.example" {
		t.Fatalf("by mail: %+v %v", byMail, err)
	}
	disk, _ := os.ReadFile(path)
	wal, _ := os.ReadFile(path + "-wal")
	for _, secret := range []string{"private body", "a private subject", "dan@dan.example"} {
		if bytes.Contains(disk, []byte(secret)) || bytes.Contains(wal, []byte(secret)) {
			t.Fatalf("%q readable on disk", secret)
		}
	}
	if ok, err := st.ClaimHeld(ctx, "tok", "<c1@x>", now.Add(25*time.Hour)); err != nil || ok {
		t.Fatalf("expired claim: %v %v", ok, err)
	}
	if ok, err := st.ClaimHeld(ctx, "tok", "<c1@x>", now); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if ok, _ := st.ClaimHeld(ctx, "tok", "<c2@x>", now); ok {
		t.Fatal("claimed twice")
	}
	if err := st.SetHeldStatus(ctx, "tok", HeldSent); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Held(ctx, "tok"); err != nil || got.Status != HeldSent || got.Raw != nil || got.ConfirmKey != st.ConfirmKey("<c1@x>") {
		t.Fatalf("after send: %+v %v", got, err)
	}
	if first, _ := st.FirstTime(ctx, "k"); !first {
		t.Fatal("first")
	}
	_ = st.Forget(ctx, "k")
	if first, _ := st.FirstTime(ctx, "k"); !first {
		t.Fatal("Forget did not free the key")
	}
}

// A 2.1 database has no owner_sent or state column. Opening it adds both,
// and marks the rows whose two ids differ, which were always mail sent for
// an owner, so bounces of those still find their conversation.
func TestMessagesColumnsAreAddedToAnOlderDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v21.db")
	s := sealer(t)
	st, err := Open(path, s)
	if err != nil {
		t.Fatal(err)
	}
	th := Thread{Token: "abcdefghijklmnopqrst", Alias: "Support <support@example.com>", CustomerName: "Jane", CustomerAddr: "jane@customer.example"}
	if err := st.CreateThread(ctx, th); err != nil {
		t.Fatal(err)
	}
	if err := st.AddMessage(ctx, th.Token, "<c1@customer.example>", "<c1@customer.example>"); err != nil {
		t.Fatal(err)
	}
	if err := st.AddMessage(ctx, th.Token, "<owner1@gmail.example>", "<out1@example.com>"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE messages DROP COLUMN owner_sent`, `ALTER TABLE messages DROP COLUMN state`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	db.Close()
	st, err = Open(path, s)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if tok, err := st.OwnerSentThread(ctx, "<out1@example.com>"); err != nil || tok != th.Token {
		t.Fatalf("owner reply after the upgrade: %q %v", tok, err)
	}
	if _, err := st.OwnerSentThread(ctx, "<c1@customer.example>"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("customer mail taken as owner-sent: %v", err)
	}
	if tok, _, err := st.Lookup(ctx, "<c1@customer.example>"); err != nil || tok != th.Token {
		t.Fatalf("old rows count as sent: %q %v", tok, err)
	}
}

// A forward is pending until it is sent: Lookup does not see it, a second
// reservation of a sent id is a duplicate, and a release drops the empty
// conversation.
func TestForwardReservation(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "f.db"))
	th := Thread{Token: "abcdefghijklmnopqrst", Alias: "Support <support@example.com>", CustomerName: "Jane", CustomerAddr: "jane@customer.example"}
	ids := []ForwardID{{Key: "support@example.com <c1@x>", Outward: "<c1@x>"}, {Key: "<fwd1@example.com>", Outward: "<c1@x>"}}
	if err := st.ReserveForward(ctx, &th, th.Token, ids); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Lookup(ctx, "<fwd1@example.com>"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pending row seen: %v", err)
	}
	if err := st.ReleaseForward(ctx, th.Token, ids, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Thread(ctx, th.Token); !errors.Is(err, ErrNotFound) {
		t.Fatalf("released conversation kept: %v", err)
	}
	if err := st.ReserveForward(ctx, &th, th.Token, ids); err != nil {
		t.Fatal(err)
	}
	if err := st.ForwardSent(ctx, ids); err != nil {
		t.Fatal(err)
	}
	if tok, out, err := st.Lookup(ctx, "<fwd1@example.com>"); err != nil || tok != th.Token || out != "<c1@x>" {
		t.Fatalf("sent forward: %q %q %v", tok, out, err)
	}
	if err := st.ReserveForward(ctx, nil, th.Token, ids); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("second reservation of a sent forward: %v", err)
	}
}

func TestBounceTokenIsStableAndFindsItsConversation(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "a.db"))
	if err := s.CreateThread(ctx, Thread{Token: "abcdefghijklmnopqrst", Alias: "support@example.com", CustomerAddr: "jane@customer.example"}); err != nil {
		t.Fatal(err)
	}
	b1, err := s.BounceToken(ctx, "abcdefghijklmnopqrst")
	if err != nil {
		t.Fatal(err)
	}
	b2, err := s.BounceToken(ctx, "abcdefghijklmnopqrst")
	if err != nil || b1 != b2 || len(b1) != 20 || b1 == "abcdefghijklmnopqrst" {
		t.Fatalf("bounce tokens %q %q: %v", b1, b2, err)
	}
	th, err := s.BounceThread(ctx, b1)
	if err != nil || th.Token != "abcdefghijklmnopqrst" {
		t.Fatalf("thread %+v: %v", th, err)
	}
	if _, err := s.BounceThread(ctx, "abcdefghijklmnopqrst"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the reply token found a conversation as a bounce token: %v", err)
	}
	if _, err := s.BounceToken(ctx, "nosuchtokennosuchtok"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bounce token for an unknown conversation: %v", err)
	}
}

func TestMarkAtReplacesAndMarkedAtReads(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "m.db"))
	ctx := context.Background()
	if _, err := s.MarkedAt(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unmarked key: %v", err)
	}
	t1 := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{t1, t1.Add(time.Hour)} {
		if err := s.MarkAt(ctx, "k", at); err != nil {
			t.Fatal(err)
		}
		got, err := s.MarkedAt(ctx, "k")
		if err != nil || !got.Equal(at) {
			t.Fatalf("MarkedAt %v %v, want %v", got, err, at)
		}
	}
}
