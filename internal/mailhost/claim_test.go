package mailhost

import (
	"context"
	"database/sql"
	"errors"
	"html"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Two customers may claim the same name. Whoever publishes their ownership
// record first wins it, the other claim is dropped, and nobody can claim it
// after that.
func TestFirstToProveWinsADomain(t *testing.T) {
	f := newPanel(t)
	ctx := context.Background()
	squatter, err := f.store.AddCustomer(ctx, "Squatter", 1, 2, 100)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := f.post("/c/"+squatter+"/domains", url.Values{"domain": {"example.test"}}); code != 200 {
		t.Fatalf("squatter claim: %d", code)
	}
	base := "/c/" + f.token
	if code, body := f.post(base+"/domains", url.Values{"domain": {"example.test"}}); code != 200 || strings.Contains(body, "already set up") {
		t.Fatalf("an unproven claim blocked the real owner: %d", code)
	}
	owner, _ := f.store.Domain(ctx, 1, "example.test")
	f.dns.txt[VerifyName("example.test")] = []string{VerifyValue(owner.VerifyToken)}
	if _, body := f.post(base+"/domains/example.test/check", nil); !strings.Contains(body, "Some records are missing") {
		t.Fatal("owner's proof was not accepted")
	}
	if _, body := f.post("/c/"+squatter+"/domains/example.test/check", nil); !strings.Contains(body, "in your list. Add it") {
		t.Fatal("losing claim was not dropped")
	}
	// Claiming the name again records a claim, as for any name, but it can
	// never be proven while the owner holds it, even with the squatter's own
	// record published.
	if _, body := f.post("/c/"+squatter+"/domains", url.Values{"domain": {"example.test"}}); strings.Contains(body, "already set up") {
		t.Fatal("adding a proven name says it is hosted here")
	}
	sq, err := f.store.CustomerByToken(ctx, squatter)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.store.Domain(ctx, sq.ID, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	f.dns.txt[VerifyName("example.test")] = append(f.dns.txt[VerifyName("example.test")], VerifyValue(again.VerifyToken))
	if _, body := f.post("/c/"+squatter+"/domains/example.test/check", nil); !strings.Contains(body, html.EscapeString(takenMsg)) {
		t.Fatal("a proven name could be proven again by another account")
	}
	if len(f.be.domains) != 1 {
		t.Fatalf("mail server got %d domains, want 1", len(f.be.domains))
	}
}

// A claim nobody proves is dropped after ClaimTTL, which frees the slot in
// the customer's allowance.
func TestUnprovenClaimsExpire(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	st.AddCustomer(ctx, "A", 1, 1, 10)
	cs, _ := st.Customers(ctx)
	if _, err := st.AddDomain(ctx, cs[0], "old.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddDomain(ctx, cs[0], "new.test"); !errors.Is(err, ErrLimit) {
		t.Fatalf("want ErrLimit, got %v", err)
	}
	st.db.Exec(`UPDATE domains SET created_at = ?`, time.Now().Add(-ClaimTTL-time.Hour).UTC().Format(stamp))
	if _, err := st.AddDomain(ctx, cs[0], "new.test"); err != nil {
		t.Fatalf("expired claim still counted: %v", err)
	}
}

// A database from before 2.2.0 is rebuilt: domains the mail server already
// has stay proven and keep their mailboxes, and a pending claim no longer
// locks the name.
func TestOldDomainsTableIsMigrated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL UNIQUE,
			max_domains INTEGER NOT NULL, max_mailboxes INTEGER NOT NULL, quota_mb INTEGER NOT NULL, created_at TEXT NOT NULL)`,
		`CREATE TABLE domains (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
			name TEXT NOT NULL UNIQUE, verify_token TEXT NOT NULL, backend_id TEXT NOT NULL DEFAULT '', verified_at TEXT NOT NULL DEFAULT '')`,
		`CREATE TABLE mailboxes (id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL REFERENCES domains(id), local TEXT NOT NULL,
			backend_id TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(domain_id, local))`,
		`INSERT INTO customers VALUES (1, 'A', 'h1', 2, 2, 10, '2026-12-01T00:00:00Z'), (2, 'B', 'h2', 2, 2, 10, '2026-12-01T00:00:00Z')`,
		`INSERT INTO domains VALUES (1, 1, 'live.test', 't1', 'dlive', '2026-12-02T00:00:00Z'), (2, 1, 'pending.test', 't2', '', '')`,
		`INSERT INTO mailboxes VALUES (1, 1, 'jane', 'mjane', '2026-12-02T00:00:00Z')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	live, err := st.Domain(ctx, 1, "live.test")
	if err != nil || live.ProvenAt.IsZero() {
		t.Fatalf("live domain lost its proof: %+v %v", live, err)
	}
	if mb, _ := st.Mailboxes(ctx, live.ID); len(mb) != 1 {
		t.Fatalf("mailboxes lost: %d", len(mb))
	}
	cs, _ := st.Customers(ctx)
	if _, err := st.AddDomain(ctx, cs[1], "pending.test"); err != nil {
		t.Fatalf("old pending claim still locks the name: %v", err)
	}
	// Another customer may record a claim (the panel never says a name is
	// hosted here), but the proven name can't be proven again.
	claim, err := st.AddDomain(ctx, cs[1], "live.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Prove(ctx, claim, time.Now()); !errors.Is(err, ErrTaken) {
		t.Fatalf("proven name could be claimed: %v", err)
	}
	var fk int
	st.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk)
	if fk != 1 {
		t.Fatal("foreign keys left off after migration")
	}
}
