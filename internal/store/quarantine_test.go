package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQuarantineIsSealedAndHeldOnce(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st := open(t, path)
	h := Held{Alias: "Support@Example.com", EnvFrom: "bounce@customer.example", Sender: "jane@customer.example", Raw: []byte("Subject: secret plans\r\n\r\nhello"), Reason: "dmarc"}
	id, added, err := st.Quarantine(ctx, "<c1@customer.example>", h)
	if err != nil || !added || len(id) != 12 {
		t.Fatalf("got %q %v %v", id, added, err)
	}
	if _, again, err := st.Quarantine(ctx, "<c1@customer.example>", h); again || err != nil {
		t.Fatalf("held twice: %v %v", again, err)
	}
	got, err := st.Quarantined(ctx, strings.ToUpper(id))
	if err != nil || got.Sender != h.Sender || got.EnvFrom != h.EnvFrom || string(got.Raw) != string(h.Raw) || got.Alias != "support@example.com" {
		t.Fatalf("got %+v %v", got, err)
	}
	st.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"customer.example", "secret plans"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("%q is readable in the database file", s)
		}
	}

	st = open(t, path)
	defer st.Close()
	if _, err := st.Quarantined(ctx, "000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing id: %v", err)
	}
	if ids, _ := st.ReleasedQuarantine(ctx); len(ids) != 0 {
		t.Fatal("released before the owner said so")
	}
	if ok, _ := st.ReleaseQuarantine(ctx, id); !ok {
		t.Fatal("release")
	}
	if ids, _ := st.ReleasedQuarantine(ctx); len(ids) != 1 || ids[0] != id {
		t.Fatalf("released %v", ids)
	}
	if l, _ := st.ListQuarantine(ctx); len(l) != 1 || !l[0].Released || l[0].Raw != nil {
		t.Fatalf("list %+v", l)
	}
}

func TestPruneDeletesOldHeldMail(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "a.db"))
	defer st.Close()
	old, _, _ := st.Quarantine(ctx, "<old@customer.example>", Held{Alias: "support@example.com", Raw: []byte("x"), Reason: "dmarc"})
	fresh, _, _ := st.Quarantine(ctx, "<new@customer.example>", Held{Alias: "support@example.com", Raw: []byte("y"), Reason: "dmarc"})
	when := time.Now().UTC().Add(-QuarantineKeep - time.Hour).Format(stamp)
	if _, err := st.db.ExecContext(ctx, `UPDATE quarantine SET created_at = ? WHERE id = ?`, when, old); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Prune(ctx, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Quarantined(ctx, old); !errors.Is(err, ErrNotFound) {
		t.Fatal("old held mail kept")
	}
	if _, err := st.Quarantined(ctx, fresh); err != nil {
		t.Fatal("fresh held mail pruned")
	}
}
