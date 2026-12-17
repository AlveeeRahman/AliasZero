package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSendingRecordKeepsTheFirstTry(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s.db"))
	ctx := context.Background()
	if _, err := st.PendingSend(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty: %v", err)
	}
	d := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	if err := st.StartSending(ctx, "k", Sending{Token: "a", MsgID: "<1@x.example>", Date: d}); err != nil {
		t.Fatal(err)
	}
	if err := st.StartSending(ctx, "k", Sending{Token: "b", MsgID: "<2@x.example>", Date: d.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	p, err := st.PendingSend(ctx, "k")
	if err != nil || p.Token != "a" || p.MsgID != "<1@x.example>" || !p.Date.Equal(d) {
		t.Fatalf("got %+v %v", p, err)
	}
	if err := st.DoneSending(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PendingSend(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after done: %v", err)
	}
}
