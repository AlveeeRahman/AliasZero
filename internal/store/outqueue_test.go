package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOutQueueKeepsMailSealedAndInOrder(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "q.db")
	st := open(t, p)
	t0 := time.Now().UTC().Truncate(time.Second)
	later, err := st.Enqueue(ctx, "b@example.com", "late@recipient.example", []byte("Subject: two\r\n\r\nbody two"), "421 busy", t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	first, err := st.Enqueue(ctx, "a@example.com", "first@recipient.example", []byte("Subject: one\r\n\r\nsecret body"), "no STARTTLS", t0.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	due, err := st.DueQueued(ctx, t0, 10)
	if err != nil || len(due) != 1 || due[0].ID != first || due[0].Rcpt != "first@recipient.example" || due[0].Tries != 1 || due[0].LastError != "no STARTTLS" || !bytes.Contains(due[0].Raw, []byte("secret body")) {
		t.Fatalf("due now: %+v %v", due, err)
	}
	if err := st.Requeue(ctx, first, "450 later", t0.Add(2*time.Hour), true); err != nil {
		t.Fatal(err)
	}
	due, _ = st.DueQueued(ctx, t0.Add(3*time.Hour), 10)
	if len(due) != 2 || due[0].ID != later || due[1].Tries != 2 || !due[1].Notified || due[1].LastError != "450 later" {
		t.Fatalf("both due, oldest next first: %+v", due)
	}
	if err := st.Postpone(ctx, first, t0.Add(5*time.Hour), false); err != nil {
		t.Fatal(err)
	}
	due, _ = st.DueQueued(ctx, t0.Add(3*time.Hour), 10)
	if len(due) != 1 || due[0].ID != later {
		t.Fatalf("a postponed mail is not due yet: %+v", due)
	}
	due, _ = st.DueQueued(ctx, t0.Add(5*time.Hour), 10)
	if len(due) != 2 || due[1].Tries != 2 {
		t.Fatalf("postponing counts no try: %+v", due)
	}
	n, oldest, err := st.QueueStats(ctx)
	if err != nil || n != 2 || oldest.IsZero() {
		t.Fatalf("stats: %d %v %v", n, oldest, err)
	}
	if err := st.Dequeue(ctx, later); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.DropQueued(ctx, first); err != nil || !ok {
		t.Fatalf("drop: %v %v", ok, err)
	}
	if ok, _ := st.DropQueued(ctx, first); ok {
		t.Fatal("dropped twice")
	}
	st.Close()
	raw, _ := os.ReadFile(p)
	for _, plain := range []string{"secret body", "first@recipient.example", "no STARTTLS"} {
		if bytes.Contains(raw, []byte(plain)) {
			t.Fatalf("%q is readable on disk", plain)
		}
	}
}
