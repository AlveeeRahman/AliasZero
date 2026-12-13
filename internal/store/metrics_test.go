package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFailuresAreSealedNewestFirstAndPruned(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st := open(t, path)
	if err := st.AddFailure(ctx, "reply", "jane@customer.example", "550 5.1.1 mailbox gone"); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFailure(ctx, "forward", "owner@mail.example", "not sent: timeout"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	raw, _ := os.ReadFile(path)
	for _, s := range []string{"customer.example", "mail.example", "mailbox gone"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("%q is readable in the database file", s)
		}
	}
	st = open(t, path)
	defer st.Close()
	l, err := st.ListFailures(ctx, 10)
	if err != nil || len(l) != 2 || l[0].Kind != "forward" || l[1].Rcpt != "jane@customer.example" || l[1].Reason != "550 5.1.1 mailbox gone" {
		t.Fatalf("list %+v %v", l, err)
	}
	if l, _ := st.ListFailures(ctx, 1); len(l) != 1 {
		t.Fatal("limit not kept")
	}
	when := time.Now().UTC().Add(-FailureKeep - time.Hour).Format(stamp)
	if _, err := st.db.ExecContext(ctx, `UPDATE failures SET created_at = ? WHERE kind = 'reply'`, when); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Prune(ctx, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListFailures(ctx, 10); len(l) != 1 || l[0].Kind != "forward" {
		t.Fatalf("after prune %+v", l)
	}
}

func TestCountsByKind(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "a.db"))
	defer st.Close()
	for _, k := range []string{"sent", "sent", "owner-sent"} {
		if err := st.AddEvent(ctx, k, ""); err != nil {
			t.Fatal(err)
		}
	}
	m, err := st.EventCounts(ctx, time.Now().Add(-time.Hour))
	if err != nil || m["sent"] != 2 || m["owner-sent"] != 1 {
		t.Fatalf("events %v %v", m, err)
	}
	if m, _ := st.EventCounts(ctx, time.Now().Add(time.Hour)); len(m) != 0 {
		t.Fatalf("future window %v", m)
	}
	if m, err := st.SuppressedCounts(ctx); err != nil || len(m) != 0 {
		t.Fatalf("suppressed %v %v", m, err)
	}
}
