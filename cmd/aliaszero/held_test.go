package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

func TestHeldReleaseAndDrop(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	key, _, err := seal.LoadOrCreateKeyFile(filepath.Join(dir, "aliaszero.key"))
	if err != nil {
		t.Fatal(err)
	}
	sl, _ := seal.New(key)
	st, err := store.Open(filepath.Join(dir, "aliaszero.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	one, _, _ := st.Quarantine(ctx, "<a@customer.example>", store.Held{Alias: "support@example.com", Sender: "jane@customer.example", Raw: []byte("x"), Reason: "dmarc"})
	two, _, _ := st.Quarantine(ctx, "<b@customer.example>", store.Held{Alias: "support@example.com", Sender: "jane@customer.example", Raw: []byte("y"), Reason: "dmarc"})
	st.Close()
	env := writeEnv(t, dir)

	var out bytes.Buffer
	if err := manage("held", []string{"--env", env}, &out, quiet); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "jane@customer.example") || !strings.Contains(out.String(), one) || !strings.Contains(out.String(), two) {
		t.Fatalf("held listed:\n%s", out.String())
	}
	out.Reset()
	if err := manage("release", []string{"--env", env, strings.ToUpper(one)}, &out, quiet); err != nil || !strings.Contains(out.String(), "released "+one) {
		t.Fatalf("release: %v %s", err, out.String())
	}
	if err := manage("drop", []string{"--env", env, two}, &out, quiet); err != nil {
		t.Fatal(err)
	}
	if err := manage("drop", []string{"--env", env, two}, &out, quiet); err == nil {
		t.Fatal("dropped a mail twice")
	}
	if err := manage("release", []string{"--env", env}, &out, quiet); err == nil {
		t.Fatal("release without an id")
	}
	out.Reset()
	_ = manage("held", []string{"--env", env}, &out, quiet)
	if !strings.Contains(out.String(), "released, waiting for the service") || strings.Contains(out.String(), two) {
		t.Fatalf("after release and drop:\n%s", out.String())
	}
}

func TestFailuresAreListedMasked(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir)
	var out bytes.Buffer
	if err := manage("failures", []string{"--env", env}, &out, quiet); err != nil || !strings.Contains(out.String(), "no failed sends") {
		t.Fatalf("empty: %v %s", err, out.String())
	}
	key, _, _ := seal.LoadOrCreateKeyFile(filepath.Join(dir, "aliaszero.key"))
	sl, _ := seal.New(key)
	st, err := store.Open(filepath.Join(dir, "aliaszero.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.AddFailure(context.Background(), "reply", "jane@customer.example", "550 5.1.1 mailbox unavailable")
	st.Close()
	out.Reset()
	if err := manage("failures", []string{"--env", env}, &out, quiet); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "jane@customer.example") || !strings.Contains(out.String(), "j***@customer.example") || !strings.Contains(out.String(), "550 5.1.1") {
		t.Fatalf("listed:\n%s", out.String())
	}
}
