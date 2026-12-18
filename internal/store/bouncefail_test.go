package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestBounceFailuresKeepTheFirstAndStartOver(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "a.db"))
	ctx := context.Background()
	t0 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	for _, d := range []time.Duration{0, time.Hour, 26 * time.Hour} {
		first, err := st.RecordBounceFailure(ctx, "Jane@Customer.example", t0.Add(d))
		if err != nil || !first.Equal(t0) {
			t.Fatalf("after %v: first %v %v, want %v", d, first, err, t0)
		}
	}
	late := t0.Add(BounceFailureKeep + time.Hour)
	if first, err := st.RecordBounceFailure(ctx, "jane@customer.example", late); err != nil || !first.Equal(late) {
		t.Fatalf("a failure past the keep time did not start over: %v %v", first, err)
	}
	if err := st.Suppress(ctx, "jane@customer.example", SuppressBounced); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Unsuppress(ctx, "jane@customer.example"); err != nil {
		t.Fatal(err)
	}
	later := late.Add(time.Hour)
	if first, err := st.RecordBounceFailure(ctx, "jane@customer.example", later); err != nil || !first.Equal(later) {
		t.Fatalf("unsuppress did not forget the failures: %v %v", first, err)
	}
}
