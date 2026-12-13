package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuppressKeepsTheFirstDateAndIsSealed(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st := open(t, path)
	if _, err := st.Suppressed(ctx, "jane@customer.example"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty: %v", err)
	}
	if err := st.Suppress(ctx, "Jane@Customer.example", SuppressBounced); err != nil {
		t.Fatal(err)
	}
	first, err := st.Suppressed(ctx, "jane@customer.example")
	if err != nil || first.Reason != SuppressBounced || first.Addr != "jane@customer.example" {
		t.Fatalf("got %+v %v", first, err)
	}
	if err := st.Suppress(ctx, "jane@customer.example", SuppressComplained); err != nil {
		t.Fatal(err)
	}
	again, _ := st.Suppressed(ctx, "jane@customer.example")
	if again.Reason != SuppressComplained || !again.At.Equal(first.At) {
		t.Fatalf("second suppress: %+v, first %+v", again, first)
	}
	st.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "customer.example") {
		t.Fatal("the address is readable in the database file")
	}

	st = open(t, path)
	if ok, err := st.Unsuppress(ctx, "JANE@customer.example"); !ok || err != nil {
		t.Fatalf("unsuppress %v %v", ok, err)
	}
	if ok, _ := st.Unsuppress(ctx, "jane@customer.example"); ok {
		t.Fatal("second unsuppress found a row")
	}
	if l, _ := st.ListSuppressed(ctx); len(l) != 0 {
		t.Fatalf("list after unsuppress: %+v", l)
	}
}
