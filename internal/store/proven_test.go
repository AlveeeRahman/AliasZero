package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// A conversation kept apart is never the customer's latest, and the proven
// senders of one conversation say nothing about another.
func TestApartConversationsAndProvenSenders(t *testing.T) {
	ctx := context.Background()
	st := open(t, filepath.Join(t.TempDir(), "p.db"))
	alias := "Support <support@example.com>"
	if err := st.CreateThread(ctx, Thread{Token: "aaaaaaaaaaaaaaaaaaaa", Alias: alias, CustomerAddr: "jane@customer.example"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateThread(ctx, Thread{Token: "bbbbbbbbbbbbbbbbbbbb", Alias: alias, CustomerAddr: "jane@customer.example", Apart: true}); err != nil {
		t.Fatal(err)
	}
	if tok, err := st.LatestThread(ctx, alias, "jane@customer.example"); err != nil || tok != "aaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("latest %q %v", tok, err)
	}
	if err := st.MarkProvenSender(ctx, "aaaaaaaaaaaaaaaaaaaa", "Jane@Customer.example"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		token, addr string
		want        bool
	}{
		{"aaaaaaaaaaaaaaaaaaaa", "jane@customer.example", true},
		{"aaaaaaaaaaaaaaaaaaaa", "bob@customer.example", false},
		{"bbbbbbbbbbbbbbbbbbbb", "jane@customer.example", false},
	} {
		if got, err := st.ProvenSender(ctx, c.token, c.addr); err != nil || got != c.want {
			t.Errorf("%s %s: %v %v, want %v", c.token, c.addr, got, err, c.want)
		}
	}
}

// A 2.2.3 database made before the apart column and the proven senders
// table gets both when it is opened.
func TestADatabaseWithoutApartIsUpgraded(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	st := open(t, path)
	if err := st.CreateThread(ctx, Thread{Token: "cccccccccccccccccccc", Alias: "S <s@x.example>", CustomerAddr: "bob@y.example"}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE thread_proven`, `ALTER TABLE threads DROP COLUMN apart`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	db.Close()
	st = open(t, path)
	if tok, err := st.LatestThread(ctx, "S <s@x.example>", "bob@y.example"); err != nil || tok != "cccccccccccccccccccc" {
		t.Fatalf("latest after upgrade %q %v", tok, err)
	}
	if err := st.MarkProvenSender(ctx, "cccccccccccccccccccc", "bob@y.example"); err != nil {
		t.Fatal(err)
	}
}
