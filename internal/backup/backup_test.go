package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/pqc"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

var now = time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)

type fixture struct {
	dir    string
	ring   seal.Ring
	st     *store.Store
	rk     *pqc.RecipientKey
	signer *pqc.SigningKey
}

func setup(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	ring := seal.NewRandomRing()
	sl, _ := seal.NewRing(ring)
	st, err := store.Open(filepath.Join(dir, "aliaszero.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	th := store.Thread{ID: "t1", Token: "tok1", Alias: "support@example.com", CustomerAddr: "jane@customer.example", CustomerName: "Jane", Status: store.StatusOpen, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateThread(context.Background(), th); err != nil {
		t.Fatal(err)
	}
	rk, _ := pqc.NewRecipientKey()
	signer, _ := pqc.SigningKeyFromSeed(ring.Signing)
	return fixture{dir, ring, st, rk, signer}
}

func TestABackupRestoresToAWorkingDatabase(t *testing.T) {
	f := setup(t)
	path, err := Make(context.Background(), f.st, f.ring, f.rk.Public(), f.signer, filepath.Join(f.dir, "backups"), now)
	if err != nil {
		t.Fatal(err)
	}
	env, _ := os.ReadFile(path)
	if bytes.Contains(env, []byte("SQLite format")) || bytes.Contains(env, f.ring.Index) {
		t.Fatal("the backup is readable without the recovery key")
	}
	out := t.TempDir()
	o, err := Restore(path, f.rk, f.signer.Public(), filepath.Join(out, "aliaszero.db"), filepath.Join(out, "data.key"))
	if err != nil {
		t.Fatal(err)
	}
	if !o.Created.Equal(now) {
		t.Fatalf("created %v", o.Created)
	}
	data, _ := os.ReadFile(filepath.Join(out, "data.key"))
	ring, err := seal.ParseRing(data)
	if err != nil {
		t.Fatal(err)
	}
	sl, _ := seal.NewRing(ring)
	st, err := store.Open(filepath.Join(out, "aliaszero.db"), sl)
	if err != nil {
		t.Fatalf("the restored database does not open with the restored key: %v", err)
	}
	defer st.Close()
	got, err := st.Thread(context.Background(), "tok1")
	if err != nil || got.CustomerAddr != "jane@customer.example" {
		t.Fatalf("restored thread: %+v %v", got, err)
	}
	if _, err := Restore(path, f.rk, f.signer.Public(), filepath.Join(out, "aliaszero.db"), filepath.Join(out, "x.key")); !errors.Is(err, ErrExists) {
		t.Fatalf("restore over an existing database: %v", err)
	}
}

func TestRestoreChecksTheSignatureFirst(t *testing.T) {
	f := setup(t)
	path, _ := Make(context.Background(), f.st, f.ring, f.rk.Public(), f.signer, f.dir, now)
	other, _ := pqc.NewSigningKey()
	out := t.TempDir()
	if _, err := Restore(path, f.rk, other.Public(), filepath.Join(out, "a.db"), filepath.Join(out, "a.key")); !errors.Is(err, pqc.ErrBadSignature) {
		t.Fatalf("wrong signer: want ErrBadSignature, got %v", err)
	}
	env, _ := os.ReadFile(path)
	env[len(env)-3] ^= 1
	os.WriteFile(path, env, 0o600)
	if _, err := Restore(path, f.rk, f.signer.Public(), filepath.Join(out, "b.db"), filepath.Join(out, "b.key")); !errors.Is(err, pqc.ErrBadSignature) {
		t.Fatalf("changed backup: want ErrBadSignature, got %v", err)
	}
	os.Remove(path + SigExt)
	if _, err := Restore(path, f.rk, f.signer.Public(), filepath.Join(out, "c.db"), filepath.Join(out, "c.key")); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("missing signature: want ErrNoSignature, got %v", err)
	}
	for _, n := range []string{"a.db", "b.db", "c.db", "a.key", "b.key", "c.key"} {
		if _, err := os.Stat(filepath.Join(out, n)); err == nil {
			t.Fatalf("%s was written after a failed check", n)
		}
	}
}

func TestABackupNeedsTheOfflineKey(t *testing.T) {
	f := setup(t)
	path, _ := Make(context.Background(), f.st, f.ring, f.rk.Public(), f.signer, f.dir, now)
	wrong, _ := pqc.NewRecipientKey()
	if _, err := Open(path, wrong, f.signer.Public()); !errors.Is(err, pqc.ErrWrongRecipient) {
		t.Fatalf("want ErrWrongRecipient, got %v", err)
	}
}

func TestTheRecoveryCopyGivesBackTheRing(t *testing.T) {
	f := setup(t)
	p := filepath.Join(f.dir, RecoveryName)
	if err := WriteRecovery(p, f.ring, f.rk.Public(), f.signer, now); err != nil {
		t.Fatal(err)
	}
	r, err := OpenRecovery(p, f.rk, f.signer.Public())
	if err != nil || !bytes.Equal(r.Marshal(), f.ring.Marshal()) {
		t.Fatalf("recovered ring differs: %v", err)
	}
	// A backup signature must not pass for a recovery copy.
	path, _ := Make(context.Background(), f.st, f.ring, f.rk.Public(), f.signer, f.dir, now)
	sig, _ := os.ReadFile(path + SigExt)
	os.WriteFile(p+SigExt, sig, 0o600)
	if _, err := OpenRecovery(p, f.rk, f.signer.Public()); !errors.Is(err, pqc.ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
	if _, err := OpenRecovery(path, f.rk, nil); !errors.Is(err, pqc.ErrWrongPurpose) {
		t.Fatalf("a backup opened as a recovery copy: %v", err)
	}
}

func TestPruneKeepsTheNewest(t *testing.T) {
	f := setup(t)
	dir := filepath.Join(f.dir, "b")
	var made []string
	for i := 0; i < 4; i++ {
		p, err := Make(context.Background(), f.st, f.ring, f.rk.Public(), f.signer, dir, now.Add(time.Duration(i)*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, p)
	}
	n, err := Prune(dir, 2)
	if err != nil || n != 2 {
		t.Fatalf("pruned %d %v", n, err)
	}
	left, _ := List(dir)
	if len(left) != 2 || left[0] != made[2] || left[1] != made[3] {
		t.Fatalf("left %v", left)
	}
	if _, err := os.Stat(made[0] + SigExt); err == nil {
		t.Fatal("an old signature was left behind")
	}
}
