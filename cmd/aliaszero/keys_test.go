package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/keystore"
	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
	"github.com/AlveeeRahman/AliasZero/internal/pqc"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// fakeCreds stands in for systemd-creds, see internal/keystore.
type fakeCreds struct{}

func rev(b []byte) []byte {
	b = bytes.Clone(b)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}

func (fakeCreds) Encrypt(name string, plain []byte, out string) error {
	return os.WriteFile(out, append([]byte("FAKECRED "+name+"\n"), rev(plain)...), 0o600)
}

func (fakeCreds) Decrypt(name, in string) ([]byte, error) {
	data, err := os.ReadFile(in)
	if err != nil {
		return nil, err
	}
	head := []byte("FAKECRED " + name + "\n")
	if !bytes.HasPrefix(data, head) {
		return nil, errors.New("wrong name")
	}
	return rev(data[len(head):]), nil
}

func (fakeCreds) Reload() error { return nil }

func TestMain(m *testing.M) {
	// The rotation test runs this binary again as another user.
	if os.Getenv("AZTEST_AS_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	etc, _ := os.MkdirTemp("", "aliaszero-etc-")
	places.CredFile = filepath.Join(etc, "data-key.cred")
	places.DefaultFile = filepath.Join(etc, "data.key")
	places.DropIn = filepath.Join(etc, "aliaszero.service.d", "10.conf")
	places.Detect = func() (keystore.Creds, string) { return nil, "tests" }
	// doctor checks that port 25 answers. Tests have no network, so it does.
	probePort25 = func(context.Context, func(context.Context, string, string) (net.Conn, error), string) error {
		return nil
	}
	// doctor asks the probed server which IP it saw. Tests have no
	// network, so it names none.
	seenIP = func(context.Context, func(context.Context, string, string) (net.Conn, error), string, string) (string, error) {
		return "", nil
	}
	// doctor fetches the MTA-STS policy over HTTPS. Tests answer with a
	// testing-mode policy for Cloudflare's MX hosts.
	fetchPolicy = func(context.Context, string) (mtasts.Policy, error) {
		return mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"*.mx.cloudflare.net"}, MaxAge: 24 * time.Hour}, nil
	}
	code := m.Run()
	os.RemoveAll(etc)
	os.Exit(code)
}

// withCreds makes the key commands see systemd-creds for one test, and
// clears the system key places afterwards.
// needRoot skips a test that opens the encrypted key credential. On a real
// server only root can open it, and keystore.Locate refuses everyone else,
// so these tests cannot pass under a normal user such as GitHub's runner.
// They still run in full wherever the suite runs as root.
func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("opens the encrypted key credential, which only root can do")
	}
}

func withCreds(t *testing.T) {
	t.Helper()
	places.Detect = func() (keystore.Creds, string) { return fakeCreds{}, "" }
	t.Cleanup(func() {
		places.Detect = func() (keystore.Creds, string) { return nil, "tests" }
		os.Remove(places.CredFile)
		os.Remove(places.DefaultFile)
		os.RemoveAll(filepath.Dir(places.DropIn))
	})
}

func key(t *testing.T, out io.Writer, args ...string) error {
	t.Helper()
	return keyCmd(args, out, quiet)
}

func threadsOut(t *testing.T, env string) string {
	t.Helper()
	var b bytes.Buffer
	if err := manage("threads", []string{"--env", env}, &b, quiet); err != nil {
		t.Fatalf("threads: %v", err)
	}
	return b.String()
}

var jane = store.Thread{ID: "t1", Token: "tok1", Alias: "Example Support <support@example.com>", CustomerAddr: "jane@customer.example", CustomerName: "Jane", Status: store.StatusOpen, CreatedAt: time.Now(), UpdatedAt: time.Now()}

// The whole upgrade of a 1.x install: move the key, keep the 1.x binary able
// to start, rotate, then drop the old key.
func TestUpgradeFrom1x(t *testing.T) {
	needRoot(t)
	withCreds(t)
	dir := t.TempDir()
	makeDB(t, dir, jane)
	env := writeEnv(t, dir)
	legacyPath := filepath.Join(dir, "aliaszero.key")
	legacyKey, _, _ := seal.LoadOrCreateKeyFile(legacyPath)
	if !strings.Contains(threadsOut(t, env), "j***@customer.example") && !strings.Contains(threadsOut(t, env), "customer.example") {
		t.Fatal("1.x database not listed")
	}

	var out bytes.Buffer
	if err := key(t, &out, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "encrypted system credential") || !strings.Contains(out.String(), "--remove-old") {
		t.Fatalf("migrate said: %s", out.String())
	}
	if _, err := os.Stat(places.DropIn); err != nil {
		t.Fatal("no unit drop-in written")
	}
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatal("migrate removed the 1.x key without --remove-old")
	}
	f, err := keystore.Locate(keyOptions(mustCfg(t, env)))
	if err != nil || f.Kind != keystore.KindCredential || len(f.Ring.Signing) != 32 || !bytes.Equal(f.Ring.Legacy, legacyKey) {
		t.Fatalf("after migrate: %v %v", f.Kind, err)
	}
	threadsOut(t, env)
	// A 1.x binary only knows the old file and az1 values: both still work.
	old, _ := seal.New(legacyKey)
	if st, err := store.Open(filepath.Join(dir, "aliaszero.db"), old); err != nil {
		t.Fatalf("1.x can no longer open the database after migrate: %v", err)
	} else {
		st.Close()
	}

	out.Reset()
	if err := key(t, &out, "rotate", "--env", env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "re-sealed") {
		t.Fatalf("rotate said: %s", out.String())
	}
	f2, _ := keystore.Locate(keyOptions(mustCfg(t, env)))
	if f2.Ring.Legacy != nil || len(f2.Ring.Keys) != 1 || !bytes.Equal(f2.Ring.Signing, f.Ring.Signing) {
		t.Fatalf("after rotate the ring is %v", f2.Ring.IDs())
	}
	if !strings.Contains(threadsOut(t, env), "Example Support") {
		t.Fatal("threads lost after rotate")
	}
	if st, err := store.Open(filepath.Join(dir, "aliaszero.db"), old); !errors.Is(err, store.ErrWrongKey) {
		t.Fatalf("after rotate the 1.x key should be refused, got %v", err)
	} else if st != nil {
		st.Close()
	}

	out.Reset()
	if err := key(t, &out, "migrate", "--env", env, "--remove-old"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacyPath); err == nil {
		t.Fatalf("--remove-old kept the old key: %s", out.String())
	}
	threadsOut(t, env)
}

func mustCfg(t *testing.T, env string) config.Config {
	t.Helper()
	c, err := loadConfig(env)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRotateRefusesWhileTheServiceRuns(t *testing.T) {
	withCreds(t)
	dir := t.TempDir()
	makeDB(t, dir, jane)
	env := writeEnv(t, dir)
	if err := key(t, io.Discard, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	release, err := keystore.Lock(filepath.Join(dir, "aliaszero.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	before, _ := os.ReadFile(places.CredFile)
	if err := key(t, io.Discard, "rotate", "--env", env); !errors.Is(err, keystore.ErrRunning) {
		t.Fatalf("want ErrRunning, got %v", err)
	}
	after, _ := os.ReadFile(places.CredFile)
	if !bytes.Equal(before, after) {
		t.Fatal("the key changed while the service held the lock")
	}
}

func TestRotateNeedsTheKeyMovedFirst(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir, jane)
	err := key(t, io.Discard, "rotate", "--env", writeEnv(t, dir))
	if err == nil || !strings.Contains(err.Error(), "key migrate") {
		t.Fatalf("want a migrate hint, got %v", err)
	}
}

func TestMigrateWithoutSystemdWritesAProtectedFile(t *testing.T) {
	t.Cleanup(func() { os.Remove(places.DefaultFile) })
	dir := t.TempDir()
	makeDB(t, dir, jane)
	env := writeEnv(t, dir)
	var out bytes.Buffer
	if err := key(t, &out, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(places.DefaultFile)
	if err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("want %s mode 0400: %v %v", places.DefaultFile, fi, err)
	}
	threadsOut(t, env)
}

func TestInitRefusesWhenADatabaseHasNoKey(t *testing.T) {
	withCreds(t)
	dir := t.TempDir()
	makeDB(t, dir)
	os.Remove(filepath.Join(dir, "aliaszero.key"))
	err := key(t, io.Discard, "init", "--env", writeEnv(t, dir))
	if err == nil || !strings.Contains(err.Error(), "RECOVERY.md") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if _, err := os.Stat(places.CredFile); err == nil {
		t.Fatal("a key was made for a database it can't open")
	}
}

func TestInitThenAKeyAlreadyExists(t *testing.T) {
	needRoot(t)
	withCreds(t)
	dir := t.TempDir()
	env := writeEnv(t, dir)
	var out bytes.Buffer
	if err := key(t, &out, "init", "--env", env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "encrypted system credential") {
		t.Fatalf("init said %s", out.String())
	}
	if err := key(t, io.Discard, "init", "--env", env); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("a second init: %v", err)
	}
}

func TestMigrateNeverReplacesADifferentKey(t *testing.T) {
	needRoot(t)
	withCreds(t)
	dir := t.TempDir()
	env := writeEnv(t, dir)
	key(t, io.Discard, "init", "--env", env)
	before, _ := os.ReadFile(places.CredFile)
	other := filepath.Join(t.TempDir(), "other.key")
	keystore.WriteFile(other, seal.NewRandomRing(), -1, -1)
	if err := key(t, io.Discard, "migrate", "--env", env, "--from", other); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Fatalf("want a refusal, got %v", err)
	}
	after, _ := os.ReadFile(places.CredFile)
	if !bytes.Equal(before, after) {
		t.Fatal("the key was replaced")
	}
}

// Backups, the recovery copy and restore, through the commands an operator
// runs.
func TestBackupRecoverAndRestoreDrill(t *testing.T) {
	needRoot(t)
	withCreds(t)
	dir := t.TempDir()
	off := t.TempDir() // the operator's own computer
	recKey := filepath.Join(off, "recovery.key")
	var out bytes.Buffer
	if err := key(t, &out, "recovery-new", "--out", recKey); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(recKey); fi.Mode().Perm() != 0o600 {
		t.Fatalf("recovery key mode %v", fi.Mode().Perm())
	}
	makeDB(t, dir, jane)
	env := writeEnv(t, dir, "ALIASZERO_RECOVERY_PUBLIC_KEY="+recKey+".pub", "ALIASZERO_BACKUP_DIR="+filepath.Join(dir, "backups"))
	if err := backupNow([]string{"--env", env}, io.Discard, quiet); err == nil || !strings.Contains(err.Error(), "key migrate") {
		t.Fatalf("a 1.x key has no signing key yet, want a migrate hint, got %v", err)
	}
	if err := key(t, io.Discard, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	signer := filepath.Join(off, "signer.pub")
	if err := key(t, io.Discard, "show-signer", "--env", env, "--out", signer); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := backupNow([]string{"--env", env}, &out, quiet); err != nil {
		t.Fatal(err)
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "backups", "*.azbackup"))
	if len(backups) != 1 {
		t.Fatalf("backups: %v", backups)
	}

	// The recovery copy, as the service writes it on start.
	cfg := mustCfg(t, env)
	f, _ := keystore.Locate(keyOptions(cfg))
	if err := keepSafe(context.Background(), withNoBackups(cfg), nil, f, quiet); err != nil {
		t.Fatal(err)
	}
	got := filepath.Join(off, "ring.recovered")
	if err := key(t, io.Discard, "recover", "--recovery-key", recKey, "--signer", signer, "--out", got, recoveryCopyPath(cfg)); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(got)
	if !bytes.Equal(data, f.Ring.Marshal()) {
		t.Fatal("the recovered ring differs")
	}

	// Restore checks the signer first.
	wrong := filepath.Join(off, "wrong.pub")
	k, _ := pqc.NewSigningKey()
	os.WriteFile(wrong, k.Public().Marshal(), 0o644)
	if err := restoreCmd([]string{"--recovery-key", recKey, "--signer", wrong, backups[0], filepath.Join(off, "r1")}, io.Discard); !errors.Is(err, pqc.ErrBadSignature) {
		t.Fatalf("wrong signer: %v", err)
	}
	if err := restoreCmd([]string{"--recovery-key", recKey, backups[0], filepath.Join(off, "r0")}, io.Discard); err == nil {
		t.Fatal("restore ran without a signer or --skip-signature")
	}
	out.Reset()
	if err := restoreCmd([]string{"--recovery-key", recKey, "--signer", signer, backups[0], filepath.Join(off, "r2")}, &out); err != nil {
		t.Fatal(err)
	}
	r, _ := os.ReadFile(filepath.Join(off, "r2", "data.key"))
	ring, _ := seal.ParseRing(r)
	sl, _ := seal.NewRing(ring)
	st, err := store.Open(filepath.Join(off, "r2", "aliaszero.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	th, err := st.Thread(context.Background(), "tok1")
	st.Close()
	if err != nil || th.CustomerAddr != "jane@customer.example" {
		t.Fatalf("restored thread %+v %v", th, err)
	}
}

func withNoBackups(c config.Config) config.Config { c.BackupEvery = 0; return c }

func TestReleaseSignAndVerify(t *testing.T) {
	d := t.TempDir()
	kp := filepath.Join(d, "release.key")
	if err := releaseKeyNew([]string{"--out", kp}, io.Discard); err != nil {
		t.Fatal(err)
	}
	sums := filepath.Join(d, "SHA256SUMS")
	os.WriteFile(sums, []byte("abc  aliaszero-linux-amd64\n"), 0o644)
	if err := releaseSign([]string{"--key", kp, sums}, io.Discard); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := verifyRelease([]string{"--pub", kp + ".pub", sums}, &out); err != nil || !strings.Contains(out.String(), "good signature") {
		t.Fatalf("%v %s", err, out.String())
	}
	other := filepath.Join(d, "other.key")
	releaseKeyNew([]string{"--out", other}, io.Discard)
	if err := verifyRelease([]string{"--pub", other + ".pub", sums}, io.Discard); !errors.Is(err, pqc.ErrBadSignature) {
		t.Fatalf("other key: %v", err)
	}
	os.WriteFile(sums, []byte("abd  aliaszero-linux-amd64\n"), 0o644)
	if err := verifyRelease([]string{"--pub", kp + ".pub", sums}, io.Discard); !errors.Is(err, pqc.ErrBadSignature) {
		t.Fatalf("changed file: %v", err)
	}
}

// As root with a database that belongs to the service user, rotation re-seals
// in a child process running as that user, so no file in the database folder
// ends up owned by root.
func TestRotateReSealsAsTheDatabaseOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to switch users")
	}
	const nobody = 65534
	base, err := os.MkdirTemp("/tmp", "aztest-owner-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	os.Chmod(base, 0o755)
	dir := filepath.Join(base, "lib")
	os.Mkdir(dir, 0o750)
	makeDB(t, dir, jane)
	exe, _ := os.Executable()
	bin := filepath.Join(base, "aliaszero.test")
	if b, err := exec.Command("cp", exe, bin).CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	os.Chmod(bin, 0o755)
	filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error { return os.Chown(p, nobody, nobody) })
	selfExe = func() (string, error) { return bin, nil }
	t.Cleanup(func() { selfExe = os.Executable })
	t.Setenv("AZTEST_AS_MAIN", "1")

	withCreds(t)
	env := writeEnv(t, t.TempDir(), "ALIASZERO_DB_PATH="+filepath.Join(dir, "aliaszero.db"))
	if err := key(t, io.Discard, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := key(t, &out, "rotate", "--env", env); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if uid, _, _ := fileOwner(filepath.Join(dir, e.Name())); uid != nobody && e.Name() != "aliaszero.db.lock" {
			t.Fatalf("%s is owned by %d after rotate", e.Name(), uid)
		}
	}
	f, _ := keystore.Locate(keyOptions(mustCfg(t, env)))
	sl, _ := seal.NewRing(f.Ring)
	st, err := store.Open(filepath.Join(dir, "aliaszero.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if n, _ := st.Stale(context.Background()); n != 0 {
		t.Fatalf("%d values left on the old key", n)
	}
}

// A key file named in the settings comes before the credential. Rotating it
// would leave the credential with the old ring, so rotate refuses.
func TestRotateRefusesWhenTheKeyIsInTwoPlaces(t *testing.T) {
	withCreds(t)
	dir := t.TempDir()
	makeDB(t, dir, jane)
	if err := key(t, io.Discard, "migrate", "--env", writeEnv(t, dir)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(places.CredFile)
	env := writeEnv(t, dir, "ALIASZERO_DATA_KEY_FILE="+filepath.Join(dir, "aliaszero.key"))
	if err := key(t, io.Discard, "rotate", "--env", env); err == nil || !strings.Contains(err.Error(), "Remove ALIASZERO_DATA_KEY_FILE") {
		t.Fatalf("want a refusal, got %v", err)
	}
	after, _ := os.ReadFile(places.CredFile)
	if !bytes.Equal(before, after) {
		t.Fatal("the credential changed")
	}
}

// A credential that is there but can't be read (after a TPM reset, say)
// is still a key in place, so migrate does not write over it.
func TestMigrateNeverReplacesAKeyItCannotRead(t *testing.T) {
	withCreds(t)
	dir := t.TempDir()
	env := writeEnv(t, dir)
	if err := key(t, io.Discard, "init", "--env", env); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(places.CredFile, []byte("not a credential this machine can open"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other.key")
	keystore.WriteFile(other, seal.NewRandomRing(), -1, -1)
	if err := key(t, io.Discard, "migrate", "--env", env, "--from", other); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if got, _ := os.ReadFile(places.CredFile); string(got) != "not a credential this machine can open" {
		t.Fatal("the unreadable credential was replaced")
	}
}

// Going back to 1.x removes the drop-in but leaves the credential. Upgrading
// again must put the drop-in back, or the service can't open the key.
func TestMigrateAgainAfterGoingBackRewritesDropIn(t *testing.T) {
	needRoot(t)
	withCreds(t)
	dir := t.TempDir()
	makeDB(t, dir, jane)
	env := writeEnv(t, dir)
	seal.LoadOrCreateKeyFile(filepath.Join(dir, "aliaszero.key"))
	if err := key(t, io.Discard, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(places.DropIn); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := key(t, &out, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	d, err := os.ReadFile(places.DropIn)
	if err != nil || !strings.Contains(string(d), "LoadCredentialEncrypted=aliaszero-data-key:"+places.CredFile) {
		t.Fatalf("drop-in not written again (%v), migrate said: %s", err, out.String())
	}
	if !strings.Contains(out.String(), "wrote the unit drop-in again") {
		t.Fatalf("migrate said: %s", out.String())
	}
	// A third run with the drop-in in place changes nothing.
	out.Reset()
	if err := key(t, &out, "migrate", "--env", env); err != nil || strings.Contains(out.String(), "drop-in again") {
		t.Fatalf("third run: %v %s", err, out.String())
	}
}
