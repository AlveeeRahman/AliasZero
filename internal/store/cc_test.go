package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestThreadCc(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "db"))
	if err := st.CreateThread(ctx, Thread{Token: "tok", Alias: "s@x.example", CustomerAddr: "jane@c.example"}); err != nil {
		t.Fatal(err)
	}
	n, err := st.AddThreadCc(ctx, "tok", []string{" Bob@C.example ", "carol@p.example", "", "bob@c.example", "dan@p.example"}, 2)
	if err != nil || n != 2 {
		t.Fatalf("added %d %v", n, err)
	}
	if n, _ := st.AddThreadCc(ctx, "tok", []string{"eve@p.example"}, 2); n != 0 {
		t.Fatalf("over the cap: %d", n)
	}
	l, err := st.ThreadCc(ctx, "tok")
	if err != nil || len(l) != 2 || l[0] != "bob@c.example" || l[1] != "carol@p.example" {
		t.Fatalf("list %q %v", l, err)
	}
	if in, _ := st.InThreadCc(ctx, "tok", "BOB@c.example"); !in {
		t.Fatal("bob not in")
	}
	if in, _ := st.InThreadCc(ctx, "other", "bob@c.example"); in {
		t.Fatal("bob in another conversation")
	}
	if in, _ := st.InThreadCc(ctx, "tok", "dan@p.example"); in {
		t.Fatal("dan past the cap")
	}

	// The people go with the conversation when it is pruned.
	if _, err := st.Prune(ctx, -time.Hour); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ThreadCc(ctx, "tok"); len(l) != 0 {
		t.Fatalf("left after prune: %q", l)
	}
}
