package mailhost

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readyDomain takes example.test through ownership and every record, the
// way a customer would, and returns the fixture's panel page path.
func readyDomain(t *testing.T, f *panelFixture) string {
	t.Helper()
	base := "/c/" + f.token
	f.post(base+"/domains", url.Values{"domain": {"example.test"}})
	d, _ := f.store.Domain(context.Background(), 1, "example.test")
	f.dns.txt[VerifyName("example.test")] = []string{VerifyValue(d.VerifyToken)}
	f.dns.publish(stalwartZone)
	if _, body := f.post(base+"/domains/example.test/check", nil); !strings.Contains(body, "Everything is in place") {
		t.Fatalf("domain not ready:\n%s", body)
	}
	return base
}

func (f *panelFixture) get(path string) string {
	f.t.Helper()
	resp, err := http.Get(f.srv.URL + path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(resp.Body)
	return b.String()
}

// A record removed after the domain was ready shows on the customer's panel
// after the daily check and is logged for the operator. Putting it back
// clears both on the next check. Receivers look these records up for every
// message (RFC 7208 section 4, RFC 6376 section 6.1.2, RFC 7489 section
// 6.6.3), so a record gone after setup is a live problem.
func TestTheDailyCheckFindsARecordRemovedAfterSetup(t *testing.T) {
	f := newPanel(t)
	var logs bytes.Buffer
	f.p.Log = slog.New(slog.NewTextHandler(&logs, nil))
	base := readyDomain(t, f)
	ctx := context.Background()

	// Not due yet: the customer's own check counts as today's.
	if n, err := f.p.Recheck(ctx); err != nil || n != 0 {
		t.Fatalf("recheck right after setup checked %d (%v), want 0", n, err)
	}
	dmarc, mx := f.dns.txt["_dmarc.example.test"], f.dns.mx["example.test"]
	delete(f.dns.txt, "_dmarc.example.test")
	delete(f.dns.mx, "example.test")
	f.clock = f.clock.Add(RecheckEvery + time.Minute)
	if n, err := f.p.Recheck(ctx); err != nil || n != 1 {
		t.Fatalf("daily recheck checked %d (%v), want 1", n, err)
	}
	page := f.get(base)
	for _, want := range []string{"Records missing", "MX example.test", "TXT _dmarc.example.test", "may go to spam"} {
		if !strings.Contains(page, want) {
			t.Fatalf("panel lacks %q after a record went missing:\n%s", want, page)
		}
	}
	if !strings.Contains(logs.String(), "missing DNS records") || !strings.Contains(logs.String(), "_dmarc.example.test") {
		t.Fatalf("operator not told:\n%s", logs.String())
	}
	// The mailboxes stay usable: the domain is still ready.
	d, _ := f.store.Domain(ctx, 1, "example.test")
	if d.VerifiedAt.IsZero() {
		t.Fatal("a missing record took the domain out of ready")
	}
	// Not checked again until a day has passed, so one warning a day at most.
	logs.Reset()
	f.clock = f.clock.Add(time.Hour)
	if n, _ := f.p.Recheck(ctx); n != 0 {
		t.Fatalf("checked again after an hour: %d", n)
	}
	// The customer puts the records back and checks: the warning goes.
	f.dns.txt["_dmarc.example.test"], f.dns.mx["example.test"] = dmarc, mx
	if _, body := f.post(base+"/domains/example.test/check", nil); strings.Contains(body, "Records missing") {
		t.Fatalf("warning stayed after the records came back:\n%s", body)
	}
	if page := f.get(base); strings.Contains(page, "Records missing") || !strings.Contains(page, `class="ok">Ready`) {
		t.Fatalf("panel after the records came back:\n%s", page)
	}
}

// A DNS lookup that fails (a timeout or a server error) is not the same as
// a record that is gone, so it never shows as missing. The domain is tried
// again on the next pass.
func TestAFailedLookupIsNotReportedAsMissing(t *testing.T) {
	f := newPanel(t)
	base := readyDomain(t, f)
	ctx := context.Background()
	f.clock = f.clock.Add(RecheckEvery + time.Minute)
	failing := &failDNS{fakeDNS: f.dns}
	f.p.Resolver = failing
	if n, err := f.p.Recheck(ctx); err != nil || n != 0 {
		t.Fatalf("recheck with DNS failing recorded %d (%v), want 0", n, err)
	}
	if page := f.get(base); strings.Contains(page, "Records missing") {
		t.Fatalf("a failed lookup shown as a missing record:\n%s", page)
	}
	f.p.Resolver = f.dns
	if n, _ := f.p.Recheck(ctx); n != 1 {
		t.Fatalf("domain not tried again once DNS answered: %d", n)
	}
}

// Domains that are not ready yet are left to the customer's own checks.
func TestTheDailyCheckSkipsDomainsNotReady(t *testing.T) {
	f := newPanel(t)
	f.post("/c/"+f.token+"/domains", url.Values{"domain": {"example.test"}})
	f.clock = f.clock.Add(2 * RecheckEvery)
	if n, err := f.p.Recheck(context.Background()); err != nil || n != 0 {
		t.Fatalf("checked a domain that isn't ready: %d (%v)", n, err)
	}
}

type failDNS struct{ *fakeDNS }

func (f *failDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	if strings.HasPrefix(n, "_dmarc.") {
		return nil, &net.DNSError{Err: "server misbehaving", Name: n, IsTemporary: true}
	}
	return f.fakeDNS.LookupTXT(context.Background(), n)
}

// A domains table made before the recheck columns existed gets them, and a
// ready domain in it is due for its first daily check.
func TestTheRecheckColumnsAreAddedToAnOlderTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL UNIQUE,
			max_domains INTEGER NOT NULL, max_mailboxes INTEGER NOT NULL, quota_mb INTEGER NOT NULL, created_at TEXT NOT NULL)`,
		`CREATE TABLE domains (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id), name TEXT NOT NULL,
			verify_token TEXT NOT NULL, backend_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
			proven_at TEXT NOT NULL DEFAULT '', verified_at TEXT NOT NULL DEFAULT '', UNIQUE(customer_id, name))`,
		`INSERT INTO customers VALUES (1, 'A', 'h1', 2, 2, 10, '2026-12-01T00:00:00Z')`,
		`INSERT INTO domains VALUES (1, 1, 'live.test', 't1', 'dlive', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z')`,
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
	due, err := st.DueForRecheck(context.Background(), time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), 10)
	if err != nil || len(due) != 1 || due[0].Name != "live.test" || !due[0].DNSCheckedAt.IsZero() {
		t.Fatalf("older table: %+v %v", due, err)
	}
}
