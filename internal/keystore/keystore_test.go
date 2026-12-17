package keystore

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
)

// fakeCreds stands in for systemd-creds. It "encrypts" by reversing the
// bytes behind a header, which is enough to prove the plain ring never sits
// in the file and that the name is checked.
type fakeCreds struct{ reloads int }

func (f *fakeCreds) Encrypt(name string, plain []byte, out string) error {
	b := bytes.Clone(plain)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return os.WriteFile(out, append([]byte("FAKECRED "+name+"\n"), b...), 0o600)
}

func (f *fakeCreds) Decrypt(name, in string) ([]byte, error) {
	data, err := os.ReadFile(in)
	if err != nil {
		return nil, err
	}
	head := []byte("FAKECRED " + name + "\n")
	if !bytes.HasPrefix(data, head) {
		return nil, errors.New("wrong credential name")
	}
	b := bytes.Clone(data[len(head):])
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b, nil
}

func (f *fakeCreds) Reload() error { f.reloads++; return nil }

func opts(t *testing.T) Options {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "etc"), 0o755)
	os.MkdirAll(filepath.Join(dir, "lib"), 0o750)
	return Options{
		CredFile:    filepath.Join(dir, "etc", "data-key.cred"),
		DefaultFile: filepath.Join(dir, "etc", "data.key"),
		DBPath:      filepath.Join(dir, "lib", "aliaszero.db"),
		Creds:       &fakeCreds{},
	}
}

func TestA1xKeyNextToTheDatabaseIsStillFound(t *testing.T) {
	o := opts(t)
	key, _, err := seal.LoadOrCreateKeyFile(o.LegacyPath())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(o.DBPath, nil, 0o600)
	f, created, err := LoadForServe(o)
	if err != nil || created {
		t.Fatalf("%v created=%v", err, created)
	}
	if f.Kind != KindLegacy || !bytes.Equal(f.Ring.Legacy, key) || len(f.Ring.Keys) != 0 {
		t.Fatalf("want the 1.x key as a legacy ring, got %v %+v", f.Kind, f.Ring.IDs())
	}
}

func TestTheOrderOfPlaces(t *testing.T) {
	o := opts(t)
	legacy := seal.NewRandomRing()
	WriteFile(o.LegacyPath(), legacy, -1, -1)
	def := seal.NewRandomRing()
	WriteFile(o.DefaultFile, def, -1, -1)
	if f, _ := Locate(o); f.Kind != KindFile || f.Path != o.DefaultFile {
		t.Fatalf("/etc file should win over the old place, got %v %s", f.Kind, f.Path)
	}
	cred := seal.NewRandomRing()
	if err := WriteCredential(o.Creds, o.CredFile, cred); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if f, _ := Locate(o); f.Kind != KindCredential || !bytes.Equal(f.Ring.Index, cred.Index) {
			t.Fatalf("the credential should win as root, got %v", f.Kind)
		}
	}
	// The service gets the decrypted credential in its own folder.
	cd := t.TempDir()
	os.WriteFile(filepath.Join(cd, CredName), cred.Marshal(), 0o400)
	o.CredentialsDir = cd
	if f, _ := Locate(o); f.Kind != KindCredential || !bytes.Equal(f.Ring.Index, cred.Index) {
		t.Fatalf("the service's credential should win, got %v", f.Kind)
	}
	o.CredentialsDir = ""
	o.EnvKey = seal.NewKeyHex()
	if f, _ := Locate(o); f.Kind != KindEnv {
		t.Fatalf("ALIASZERO_DATA_KEY should win over files, got %v", f.Kind)
	}
}

func TestTheCredentialFileHoldsNoPlainKey(t *testing.T) {
	o := opts(t)
	r := seal.NewRandomRing()
	if err := WriteCredential(o.Creds, o.CredFile, r); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(o.CredFile)
	if bytes.Contains(data, r.Marshal()) {
		t.Fatal("the plain ring is in the credential file")
	}
	if fi, _ := os.Stat(o.CredFile); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	drop := filepath.Join(t.TempDir(), "d", "10.conf")
	if err := WriteDropIn(o.Creds, drop, o.CredFile); err != nil {
		t.Fatal(err)
	}
	d, _ := os.ReadFile(drop)
	if !strings.Contains(string(d), "LoadCredentialEncrypted=aliaszero-data-key:"+o.CredFile) || o.Creds.(*fakeCreds).reloads != 1 {
		t.Fatalf("drop-in: %s", d)
	}
}

func TestAMissingKeyIsNeverReplacedWhenADatabaseExists(t *testing.T) {
	o := opts(t)
	os.WriteFile(o.DBPath, []byte("x"), 0o600)
	_, created, err := LoadForServe(o)
	if !errors.Is(err, ErrNoKey) || created || !strings.Contains(err.Error(), "RECOVERY.md") {
		t.Fatalf("want a key-loss refusal, got created=%v %v", created, err)
	}
	for _, p := range []string{o.DefaultFile, o.LegacyPath()} {
		if exists(p) {
			t.Fatalf("%s was made", p)
		}
	}
}

func TestANewInstallGetsAVersion2RingAwayFromTheDatabase(t *testing.T) {
	o := opts(t)
	f, created, err := LoadForServe(o)
	if err != nil || !created || f.Path != o.DefaultFile {
		t.Fatalf("%v created=%v path=%s", err, created, f.Path)
	}
	if len(f.Ring.Keys) != 1 || f.Ring.Legacy != nil || len(f.Ring.Signing) != 32 {
		t.Fatalf("new ring: %v", f.Ring.IDs())
	}
	if fi, _ := os.Stat(o.DefaultFile); fi.Mode().Perm() != 0o400 {
		t.Fatalf("mode %v, want 0400", fi.Mode().Perm())
	}
	if exists(o.LegacyPath()) {
		t.Fatal("a key was written next to the database")
	}
	again, created, err := LoadForServe(o)
	if err != nil || created || !bytes.Equal(again.Ring.Index, f.Ring.Index) {
		t.Fatalf("second start: created=%v %v", created, err)
	}
}

func TestAKeyFileOthersCanReadIsRefused(t *testing.T) {
	o := opts(t)
	WriteFile(o.DefaultFile, seal.NewRandomRing(), -1, -1)
	os.Chmod(o.DefaultFile, 0o644)
	if _, err := Locate(o); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("want a mode refusal, got %v", err)
	}
}

func TestAnUnwritableDefaultGivesTheInitCommand(t *testing.T) {
	o := opts(t)
	o.DefaultFile = "/proc/aliaszero-cannot-write/data.key"
	_, _, err := LoadForServe(o)
	if err == nil || !strings.Contains(err.Error(), "sudo aliaszero key init") {
		t.Fatalf("want the init hint, got %v", err)
	}
}

func TestTheLockKeepsASecondHolderOut(t *testing.T) {
	db := filepath.Join(t.TempDir(), "aliaszero.db")
	release, err := Lock(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(db); !errors.Is(err, ErrRunning) {
		t.Fatalf("want ErrRunning, got %v", err)
	}
	release()
	r2, err := Lock(db)
	if err != nil {
		t.Fatal(err)
	}
	r2()
}

func TestSystemdVersion(t *testing.T) {
	v, err := systemdVersion("systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT")
	if err != nil || v != 255 {
		t.Fatal(v, err)
	}
	if _, err := systemdVersion("nonsense"); err == nil {
		t.Fatal("read a version from nonsense")
	}
}

// The real systemd-creds, where this machine has it. On a machine without a
// TPM, --with-key=auto uses the host key in /var/lib/systemd/credential.secret.
func TestRealSystemdCreds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("systemd-creds needs root")
	}
	if _, err := exec.LookPath("systemd-creds"); err != nil {
		t.Skip("no systemd-creds here")
	}
	ring := seal.NewRandomRing().WithNewSigning()
	path := filepath.Join(t.TempDir(), "data-key.cred")
	if err := WriteCredential(Systemd{}, path, ring); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, ring.Marshal()) || bytes.Contains(raw, []byte(hex.EncodeToString(ring.Index))) {
		t.Fatal("the credential file holds the key in the clear")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	f, err := Locate(Options{CredFile: path, Creds: Systemd{}})
	if err != nil || f.Kind != KindCredential || !bytes.Equal(f.Ring.Marshal(), ring.Marshal()) {
		t.Fatalf("read back: %v %v", f.Kind, err)
	}
	// The name is bound into the credential, so a copy renamed for another
	// service is refused.
	if _, err := (Systemd{}).Decrypt("other-name", path); err == nil {
		t.Fatal("a credential opened under another name")
	}
}

// Only root can read the host key, so the real systemd-creds refuses anyone
// else with ErrNeedRoot before it runs, and Locate passes that on unchanged.
func TestRealSystemdCredsNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as a normal user only")
	}
	if _, err := (Systemd{}).Decrypt(CredName, "/nonexistent"); !errors.Is(err, ErrNeedRoot) {
		t.Fatalf("want ErrNeedRoot, got %v", err)
	}
	o := Options{CredFile: filepath.Join(t.TempDir(), "data-key.cred"), Creds: Systemd{}}
	os.WriteFile(o.CredFile, []byte("sealed"), 0o400)
	if _, err := Locate(o); err != ErrNeedRoot {
		t.Fatalf("want ErrNeedRoot from Locate, got %v", err)
	}
}
