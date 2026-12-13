package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAliasStates(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "db"))
	if s, err := st.AliasState(ctx, "support@example.com"); err != nil || s != AliasOn {
		t.Fatalf("new address: %q %v", s, err)
	}
	if err := st.SetAliasState(ctx, " Support@Example.com ", AliasPaused); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAliasState(ctx, "sales@example.com", AliasDisabled); err != nil {
		t.Fatal(err)
	}
	if s, _ := st.AliasState(ctx, "SUPPORT@example.com"); s != AliasPaused {
		t.Fatalf("paused: %q", s)
	}
	if err := st.SetAliasState(ctx, "support@example.com", AliasDisabled); err != nil {
		t.Fatal(err)
	}
	l, err := st.ListAliasStates(ctx)
	if err != nil || len(l) != 2 || l[0].Alias != "sales@example.com" || l[1].State != AliasDisabled {
		t.Fatalf("list %+v %v", l, err)
	}
	if err := st.SetAliasState(ctx, "support@example.com", AliasOn); err != nil {
		t.Fatal(err)
	}
	if s, _ := st.AliasState(ctx, "support@example.com"); s != AliasOn {
		t.Fatalf("on again: %q", s)
	}
	if err := st.SetAliasState(ctx, "support@example.com", "deleted"); err == nil {
		t.Fatal("unknown state taken")
	}
}

func TestBlocks(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	st := open(t, path)
	for _, bad := range []string{"", "nobody", "a@", "a@b", "a b@c.example", "a@b@c.example"} {
		if _, err := st.AddBlock(ctx, bad); err == nil {
			t.Fatalf("%q taken", bad)
		}
	}
	if added, err := st.AddBlock(ctx, " Pest@Spam.example "); !added || err != nil {
		t.Fatalf("add %v %v", added, err)
	}
	if added, _ := st.AddBlock(ctx, "pest@spam.example"); added {
		t.Fatal("added twice")
	}
	if _, err := st.AddBlock(ctx, "@Junk.example"); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"pest@spam.example":   true,
		"PEST@SPAM.EXAMPLE":   true,
		"other@spam.example":  false,
		"anyone@junk.example": true,
		"a@sub.junk.example":  false,
		"a@notjunk.example":   false,
		"":                    false,
		"@junk.example":       false,
	} {
		if got, err := st.IsBlocked(ctx, addr); got != want || err != nil {
			t.Fatalf("%q: %v %v", addr, got, err)
		}
	}
	l, err := st.ListBlocks(ctx)
	if err != nil || len(l) != 2 || l[0].Sender != "pest@spam.example" || l[0].Hits != 2 || l[1].Sender != "@junk.example" || l[1].Hits != 1 {
		t.Fatalf("list %+v %v", l, err)
	}
	if ok, _ := st.RemoveBlock(ctx, "PEST@spam.example"); !ok {
		t.Fatal("remove")
	}
	if ok, _ := st.RemoveBlock(ctx, "pest@spam.example"); ok {
		t.Fatal("removed twice")
	}
	if hit, _ := st.IsBlocked(ctx, "pest@spam.example"); hit {
		t.Fatal("still blocked")
	}
	st.Close()
	b, _ := os.ReadFile(path)
	if strings.Contains(strings.ToLower(string(b)), "junk.example") {
		t.Fatal("a blocked domain is readable on disk")
	}
}
