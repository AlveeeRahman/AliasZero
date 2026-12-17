package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
)

const legacyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func legacyRing(t *testing.T) seal.Ring {
	t.Helper()
	k, _ := seal.ParseKey(legacyHex)
	r, err := seal.LegacyRing(k)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ringStore(t *testing.T, path string, r seal.Ring) (*Store, error) {
	t.Helper()
	s, err := seal.NewRing(r)
	if err != nil {
		t.Fatal(err)
	}
	return Open(path, s)
}

// fill writes one row into every table that has sealed columns.
func fill(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()
	if err := st.CreateThread(ctx, Thread{Token: "tok", Alias: "Support <s@x.example>", CustomerName: "Jane", CustomerAddr: "jane@c.example"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddMessage(ctx, "tok", "<in@c.example>", "<out@x.example>"); err != nil {
		t.Fatal(err)
	}
	if err := st.Hold(ctx, HeldStart{Token: "conf", MailID: "<m@o.example>", Owner: "o@o.example", Customer: "jane@c.example", Rcpt: "start@x.example", Raw: []byte("Subject: hi\r\n\r\nbody"), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutKey(ctx, "jane@c.example", "wkd", "-----BEGIN PGP PUBLIC KEY BLOCK-----"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutRelayKey(ctx, []byte("relay secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddBlock(ctx, "pest@c.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddThreadCc(ctx, "tok", []string{"bob@c.example"}, 19); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddDomain(ctx, "second.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutSupportAddress(ctx, SupportAddress{Addr: "help@second.example", Name: "Help", Owners: []string{"own@o.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Suppress(ctx, "gone@c.example", SuppressBounced); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Quarantine(ctx, "<q@c.example>", Held{Alias: "s@x.example", EnvFrom: "b@c.example", Sender: "jane@c.example", Raw: []byte("Subject: held\r\n\r\nheld body"), Reason: "dmarc"}); err != nil {
		t.Fatal(err)
	}
	if err := st.StartSending(ctx, "forward k1", Sending{Token: "tok1", MsgID: "<m1@x.example>", Date: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFailure(ctx, "reply", "jane@c.example", "550 gone"); err != nil {
		t.Fatal(err)
	}
}

// as1x removes the check row, which AliasZero 1.x never wrote.
func as1x(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DROP TABLE key_check`); err != nil {
		t.Fatal(err)
	}
}

func readBack(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()
	th, err := st.Thread(ctx, "tok")
	if err != nil || th.CustomerAddr != "jane@c.example" || th.CustomerName != "Jane" {
		t.Fatalf("thread: %+v %v", th, err)
	}
	if tok, out, err := st.Lookup(ctx, "<out@x.example>"); err != nil || tok != "tok" || out != "<out@x.example>" {
		t.Fatalf("lookup: %q %q %v", tok, out, err)
	}
	if h, err := st.Held(ctx, "conf"); err != nil || h.Owner != "o@o.example" || !strings.Contains(string(h.Raw), "body") {
		t.Fatalf("held: %+v %v", h, err)
	}
	if _, k, _, err := st.Key(ctx, "jane@c.example"); err != nil || !strings.Contains(k, "PGP") {
		t.Fatalf("pgp key: %v", err)
	}
	if d, ok, err := st.RelayKey(ctx); err != nil || !ok || string(d) != "relay secret" {
		t.Fatalf("relay key: %v", err)
	}
	if l, err := st.ListSuppressed(ctx); err != nil || len(l) != 1 || l[0].Addr != "gone@c.example" {
		t.Fatalf("suppressed: %+v %v", l, err)
	}
	if _, err := st.Suppressed(ctx, "GONE@c.example"); err != nil {
		t.Fatalf("suppressed lookup: %v", err)
	}
	if l, err := st.ListBlocks(ctx); err != nil || len(l) != 1 || l[0].Sender != "pest@c.example" {
		t.Fatalf("blocks: %+v %v", l, err)
	}
	if l, err := st.ThreadCc(ctx, "tok"); err != nil || len(l) != 1 || l[0] != "bob@c.example" {
		t.Fatalf("thread cc: %q %v", l, err)
	}
	if in, err := st.InThreadCc(ctx, "tok", "bob@c.example"); err != nil || !in {
		t.Fatalf("thread cc lookup: %v", err)
	}
	if d, err := st.Domains(ctx); err != nil || len(d) != 1 || d[0] != "second.example" {
		t.Fatalf("domains: %q %v", d, err)
	}
	if a, err := st.SupportAddresses(ctx); err != nil || len(a) != 1 || a[0].Name != "Help" || a[0].Owners[0] != "own@o.example" {
		t.Fatalf("support addresses: %+v %v", a, err)
	}
	l, err := st.ListQuarantine(ctx)
	if err != nil || len(l) != 1 {
		t.Fatalf("quarantine: %+v %v", l, err)
	}
	if q, err := st.Quarantined(ctx, l[0].ID); err != nil || q.Sender != "jane@c.example" || q.EnvFrom != "b@c.example" || !strings.Contains(string(q.Raw), "held body") {
		t.Fatalf("quarantined: %+v %v", q, err)
	}
	if p, err := st.PendingSend(ctx, "forward k1"); err != nil || p.Token != "tok1" || p.MsgID != "<m1@x.example>" {
		t.Fatalf("sending: %+v %v", p, err)
	}
	if f, err := st.ListFailures(ctx, 5); err != nil || len(f) != 1 || f[0].Rcpt != "jane@c.example" || f[0].Reason != "550 gone" {
		t.Fatalf("failures: %+v %v", f, err)
	}
}

func TestA1xDatabaseOpensAndGetsACheckRow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	st, err := ringStore(t, path, legacyRing(t))
	if err != nil {
		t.Fatal(err)
	}
	fill(t, st)
	st.Close()
	as1x(t, path)

	st, err = ringStore(t, path, legacyRing(t))
	if err != nil {
		t.Fatalf("1.x database with its own key: %v", err)
	}
	defer st.Close()
	readBack(t, st)
	var v string
	if err := st.db.QueryRow(`SELECT value FROM key_check`).Scan(&v); err != nil || !strings.HasPrefix(v, "az1:") {
		t.Fatalf("check row %q %v: an unrotated database must stay readable by 1.x", v, err)
	}
}

func TestAWrong1xKeyIsRefusedAndWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	st, _ := ringStore(t, path, legacyRing(t))
	fill(t, st)
	st.Close()
	as1x(t, path)

	if _, err := ringStore(t, path, seal.NewRandomRing()); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("want ErrWrongKey, got %v", err)
	}
	st, err := ringStore(t, path, legacyRing(t))
	if err != nil {
		t.Fatalf("the right key no longer opens it after a wrong try: %v", err)
	}
	st.Close()
}

func TestResealMovesEveryValueToTheNewKey(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	old := legacyRing(t)
	st, _ := ringStore(t, path, old)
	fill(t, st)
	st.Close()

	both := old.WithNewKey()
	st, err := ringStore(t, path, both)
	if err != nil {
		t.Fatal(err)
	}
	stale, _ := st.Stale(ctx)
	if stale == 0 {
		t.Fatal("nothing counted as stale before the reseal")
	}
	n, err := st.Reseal(ctx)
	if err != nil || n != stale {
		t.Fatalf("reseal %d of %d: %v", n, stale, err)
	}
	if left, _ := st.Stale(ctx); left != 0 {
		t.Fatalf("%d values still on the old key", left)
	}
	st.Close()

	st, err = ringStore(t, path, both.Retired())
	if err != nil {
		t.Fatalf("new key alone does not open the database: %v", err)
	}
	readBack(t, st)
	st.Close()

	if _, err := ringStore(t, path, old); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("the dropped key still opens the database: %v", err)
	}
}

func TestAStoppedResealChangesNothing(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	old := legacyRing(t)
	st, _ := ringStore(t, path, old)
	fill(t, st)
	// A value the ring can't open makes the reseal fail half way.
	if _, err := st.db.Exec(`INSERT INTO pgp_keys (customer_key, source, armored, updated_at) VALUES ('zz', 'wkd', 'az1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', '')`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, _ = ringStore(t, path, old.WithNewKey())
	if _, err := st.Reseal(ctx); err == nil {
		t.Fatal("reseal went through a value it could not open")
	}
	st.Close()
	st, err := ringStore(t, path, old)
	if err != nil {
		t.Fatalf("old key no longer opens after a failed reseal: %v", err)
	}
	defer st.Close()
	readBack(t, st)
}

func TestSnapshotIsAWholeSealedCopy(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	r := seal.NewRandomRing()
	st, _ := ringStore(t, filepath.Join(dir, "a.db"), r)
	fill(t, st)
	snap := filepath.Join(dir, "copy.db")
	if err := st.Snapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	st.Close()
	raw, _ := os.ReadFile(snap)
	if strings.Contains(string(raw), "jane@c.example") {
		t.Fatal("snapshot holds a plain address")
	}
	st, err := ringStore(t, snap, r)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	readBack(t, st)
}
