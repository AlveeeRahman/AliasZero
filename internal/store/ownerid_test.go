package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The id an owner's own mail had is kept sealed beside the id the customer
// saw, and only for mail sent for an owner that had a real Message-ID.
func TestOwnerIDIsKeptSealedForOwnerMailOnly(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st := open(t, path)
	if err := st.CreateThread(ctx, Thread{Token: "tok", Alias: "a@b", CustomerName: "n", CustomerAddr: "c@d"}); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.AddOwnerSent(ctx, "tok", "<own-1@mail.owner.example>", "<out-1@b>"))
	must(st.AddOwnerSent(ctx, "tok", "sha256:00ff", "<out-2@b>"))
	must(st.AddMessage(ctx, "tok", "<cust-1@d>", "<cust-1@d>"))

	if got, err := st.OwnerID(ctx, "<out-1@b>"); err != nil || got != "<own-1@mail.owner.example>" {
		t.Fatalf("owner id %q %v", got, err)
	}
	for _, id := range []string{"<out-2@b>", "<cust-1@d>", "<nobody@b>"} {
		if _, err := st.OwnerID(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", id, err)
		}
	}
	st.Close()
	all, err := os.ReadFile(path)
	must(err)
	if bytes.Contains(all, []byte("own-1@mail.owner.example")) {
		t.Fatal("the owner's id is readable in the database file")
	}
}
