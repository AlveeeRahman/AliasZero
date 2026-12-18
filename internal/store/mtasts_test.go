package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
)

func TestMTASTSPolicyOutlivesARestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "az.db")
	st := open(t, path)
	p := mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"mx1.secret-customer.example"}, MaxAge: 7 * 24 * time.Hour}
	exp := time.Now().Add(p.MaxAge).Truncate(time.Second)
	if err := st.SaveMTASTSPolicy(ctx, "secret-customer.example", "20261218", p, exp); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st = open(t, path)
	id, got, gotExp, ok, err := st.MTASTSPolicy(ctx, "secret-customer.example")
	if err != nil || !ok {
		t.Fatalf("not found after a restart: %v", err)
	}
	if id != "20261218" || got.Mode != p.Mode || len(got.MX) != 1 || got.MX[0] != p.MX[0] || got.MaxAge != p.MaxAge || !gotExp.Equal(exp) {
		t.Fatalf("got %q %+v %v", id, got, gotExp)
	}
	st.Close()
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "secret-customer") {
		t.Fatal("the domain is readable on disk")
	}
}

func TestAnExpiredMTASTSPolicyIsGone(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "az.db"))
	p := mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"mx.example"}, MaxAge: time.Hour}
	if err := st.SaveMTASTSPolicy(ctx, "old.example", "1", p, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok, err := st.MTASTSPolicy(ctx, "old.example"); ok || err != nil {
		t.Fatalf("an expired policy came back: %v %v", ok, err)
	}
	if err := st.SaveMTASTSPolicy(ctx, "new.example", "2", p, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM mtasts_cache`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("expired rows not dropped: %d %v", n, err)
	}
}
