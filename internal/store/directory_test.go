package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheDirectoryKeepsDomainsAndAddresses(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "db"))
	ctx := context.Background()
	if rev, err := st.DirectoryRev(ctx); err != nil || rev != 0 {
		t.Fatalf("new rev %d %v", rev, err)
	}
	if ok, err := st.AddDomain(ctx, " Second.Example "); !ok || err != nil {
		t.Fatalf("add: %v %v", ok, err)
	}
	if ok, _ := st.AddDomain(ctx, "second.example"); ok {
		t.Fatal("added twice")
	}
	rev1, _ := st.DirectoryRev(ctx)
	if rev1 != 1 {
		t.Fatalf("rev after one change %d", rev1)
	}
	a := SupportAddress{Addr: "Help@Second.Example", Name: " Help ", Owners: []string{"A@o.example", " ", "b@o.example"}}
	if ok, err := st.PutSupportAddress(ctx, a); !ok || err != nil {
		t.Fatalf("put: %v %v", ok, err)
	}
	if ok, _ := st.PutSupportAddress(ctx, a); ok {
		t.Fatal("the same address counted as a change")
	}
	if rev, _ := st.DirectoryRev(ctx); rev != 2 {
		t.Fatalf("rev %d", rev)
	}
	got, err := st.SupportAddresses(ctx)
	if err != nil || len(got) != 1 || got[0].Addr != "help@second.example" || got[0].Name != "Help" || strings.Join(got[0].Owners, " ") != "a@o.example b@o.example" {
		t.Fatalf("%+v %v", got, err)
	}
	a.Owners = nil
	if ok, _ := st.PutSupportAddress(ctx, a); !ok {
		t.Fatal("changing the owners is a change")
	}
	if got, _ := st.SupportAddresses(ctx); len(got[0].Owners) != 0 {
		t.Fatalf("owners kept: %+v", got)
	}
	if _, err := st.RemoveDomain(ctx, "second.example"); !errors.Is(err, ErrInUse) {
		t.Fatalf("removed a domain in use: %v", err)
	}
	if ok, _ := st.RemoveSupportAddress(ctx, "HELP@second.example"); !ok {
		t.Fatal("remove address")
	}
	if ok, err := st.RemoveDomain(ctx, "second.example"); !ok || err != nil {
		t.Fatalf("remove domain %v %v", ok, err)
	}
	if d, _ := st.Domains(ctx); len(d) != 0 {
		t.Fatalf("left %q", d)
	}
	if ok, _ := st.RemoveDomain(ctx, "second.example"); ok {
		t.Fatal("removed twice")
	}
	if rev, _ := st.DirectoryRev(ctx); rev != 5 {
		t.Fatalf("rev %d, want 5", rev)
	}
}

func TestTheDirectoryIsSealed(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "db"))
	ctx := context.Background()
	st.AddDomain(ctx, "hidden-domain.example")
	st.PutSupportAddress(ctx, SupportAddress{Addr: "help@hidden-domain.example", Name: "Visible Name", Owners: []string{"secret-owner@o.example"}})
	for _, q := range []string{`SELECT domain_key || name FROM domains`, `SELECT addr_key || addr || name || owners FROM support_addresses`} {
		var row string
		if err := st.db.QueryRow(q).Scan(&row); err != nil {
			t.Fatal(err)
		}
		for _, plain := range []string{"hidden-domain", "Visible Name", "secret-owner"} {
			if strings.Contains(row, plain) {
				t.Fatalf("%q stored in plain text", plain)
			}
		}
	}
}
