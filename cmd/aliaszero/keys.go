package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/backup"
	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/keystore"
	"github.com/AlveeeRahman/AliasZero/internal/pqc"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// places holds the system paths the key commands use. Tests point them at a
// temporary folder.
var places = struct {
	CredFile, DefaultFile, DropIn string
	Detect                        func() (keystore.Creds, string)
}{keystore.CredFile, keystore.DefaultFile, keystore.DropIn, keystore.DetectSystemd}

func keyOptions(cfg config.Config) keystore.Options {
	creds, _ := places.Detect()
	o := keystore.Standard(cfg.DBPath, cfg.DataKey, cfg.DataKeyFile, creds)
	o.CredFile, o.DefaultFile = places.CredFile, places.DefaultFile
	return o
}

const keyUsage = `usage: aliaszero key COMMAND

  init                       make the key for a new install (as root)
  migrate [--from FILE] [--remove-old]
                             move the key away from the database (as root)
  rotate                     add a new data key and re-seal every value with it
                             (as root, with the service stopped)
  rotate-signing             make a new backup signing key (as root, service stopped)
  show-signer [--out FILE]   print the public key that checks backup signatures
  recovery-new --out FILE    make an offline recovery key (on your own computer)
  recover --recovery-key FILE [--signer FILE] [--out FILE] COPY
                             get the key ring back from the recovery copy

Each takes --env FILE (default /etc/aliaszero/env). See docs/RECOVERY.md.
`

func keyCmd(args []string, out io.Writer, log *slog.Logger) error {
	if len(args) == 0 {
		return errors.New(keyUsage)
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("key "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	env := fs.String("env", DefaultEnvFile, "settings file")
	from := fs.String("from", "", "")
	removeOld := fs.Bool("remove-old", false, "")
	replace := fs.Bool("replace", false, "")
	useFile := fs.Bool("file", false, "")
	asUser := fs.String("user", "aliaszero", "")
	outPath := fs.String("out", "", "")
	recKey := fs.String("recovery-key", "", "")
	signerPath := fs.String("signer", "", "")
	db := fs.String("db", "", "")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%v\n%s", err, keyUsage)
	}
	rest := fs.Args()

	switch sub {
	case "recovery-new":
		return recoveryNew(*outPath, out)
	case "recover":
		return recoverRing(*recKey, *signerPath, *outPath, rest, out)
	case "_as-owner":
		return ownerJobFromStdin(*db, rest, out)
	}

	cfg, err := loadConfig(*env)
	if err != nil {
		return err
	}
	o := keyOptions(cfg)
	switch sub {
	case "init":
		return keyInit(cfg, o, *useFile, *asUser, out)
	case "migrate":
		return keyMigrate(cfg, o, *from, *removeOld, *replace, *useFile, out)
	case "rotate":
		return keyRotate(cfg, o, out)
	case "rotate-signing":
		return keyRotateSigning(cfg, o, out)
	case "show-signer":
		f, err := keystore.Locate(o)
		if err != nil {
			return err
		}
		if len(f.Ring.Signing) == 0 {
			return errors.New("this key ring has no signing key yet, run: sudo aliaszero key migrate")
		}
		sk, err := pqc.SigningKeyFromSeed(f.Ring.Signing)
		if err != nil {
			return err
		}
		pub := sk.Public().Marshal()
		if *outPath != "" {
			return writeNew(*outPath, pub, 0o644)
		}
		_, err = out.Write(pub)
		return err
	}
	return fmt.Errorf("unknown key command %q\n%s", sub, keyUsage)
}

// target decides where a ring is stored: the encrypted credential when
// systemd can make one, otherwise /etc/aliaszero/data.key.
func target(o keystore.Options, useFile bool) keystore.Kind {
	if o.Creds != nil && !useFile {
		return keystore.KindCredential
	}
	return keystore.KindFile
}

// storeRing writes r to the place kind names. A file belongs to uid:gid.
func storeRing(o keystore.Options, kind keystore.Kind, path string, r seal.Ring, uid, gid int) error {
	switch kind {
	case keystore.KindCredential:
		return keystore.WriteCredential(o.Creds, o.CredFile, r)
	case keystore.KindFile:
		return keystore.WriteFile(path, r, uid, gid)
	}
	return fmt.Errorf("the key is in %s, which this command can't change. Move it first: sudo aliaszero key migrate", kind)
}

// readBack reads the ring from the place it was stored, as the service would.
func readBack(o keystore.Options, kind keystore.Kind, path string) (seal.Ring, error) {
	if kind == keystore.KindCredential {
		data, err := o.Creds.Decrypt(keystore.CredName, o.CredFile)
		if err != nil {
			return seal.Ring{}, err
		}
		return seal.ParseRing(data)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return seal.Ring{}, err
	}
	return seal.ParseRing(data)
}

// covers reports whether every value r opens, n opens the same way.
func covers(n, r seal.Ring) bool {
	if !bytes.Equal(n.Index, r.Index) || !bytes.Equal(n.Legacy, r.Legacy) {
		return false
	}
	for _, k := range r.Keys {
		found := false
		for _, m := range n.Keys {
			found = found || bytes.Equal(k, m)
		}
		if !found {
			return false
		}
	}
	return true
}

func lookupUser(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s: %w", name, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

// dbOwner returns the owner of the database, or of its folder when there is
// no database yet.
func dbOwner(dbPath string) (int, int, bool) {
	for _, p := range []string{dbPath, filepath.Dir(dbPath)} {
		if uid, gid, ok := fileOwner(p); ok {
			return uid, gid, true
		}
	}
	return 0, 0, false
}

func say(out io.Writer, format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }

func keyInit(cfg config.Config, o keystore.Options, useFile bool, asUser string, out io.Writer) error {
	f, err := keystore.Locate(o)
	if err == nil {
		return fmt.Errorf("a database key already exists (%s %s), nothing changed", f.Kind, f.Path)
	}
	if !errors.Is(err, keystore.ErrNoKey) {
		return err
	}
	if _, err := os.Stat(cfg.DBPath); err == nil {
		return fmt.Errorf("there is a database at %s but no key for it. A new key would never open it. Restore the key instead, see docs/RECOVERY.md", cfg.DBPath)
	}
	r := seal.NewRandomRing()
	kind := target(o, useFile)
	uid, gid := -1, -1
	if kind == keystore.KindFile && os.Geteuid() == 0 {
		if uid, gid, err = lookupUser(asUser); err != nil {
			return err
		}
	}
	if err := storeRing(o, kind, o.DefaultFile, r, uid, gid); err != nil {
		return err
	}
	if kind == keystore.KindCredential {
		if err := keystore.WriteDropIn(o.Creds, places.DropIn, o.CredFile); err != nil {
			return err
		}
		say(out, "made a new database key, sealed as an encrypted system credential in %s", o.CredFile)
	} else {
		say(out, "made a new database key in %s (mode 0400). systemd-creds was not used: %s", o.DefaultFile, whyNoCreds(o, useFile))
	}
	say(out, "key ids: %s", strings.Join(r.IDs(), " "))
	say(out, "Next: make an offline recovery key on your own computer (aliaszero key recovery-new) and set ALIASZERO_RECOVERY_PUBLIC_KEY. See docs/RECOVERY.md.")
	return nil
}

func whyNoCreds(o keystore.Options, useFile bool) string {
	if useFile {
		return "--file was given"
	}
	_, why := places.Detect()
	return why
}

func keyMigrate(cfg config.Config, o keystore.Options, from string, removeOld, replace, useFile bool, out io.Writer) error {
	var src keystore.Found
	var err error
	if from != "" {
		fi, err := os.Stat(from)
		if err != nil {
			return err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s can be read by other users (mode %v), run: chmod 600 %s", from, fi.Mode().Perm(), from)
		}
		data, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		r, err := seal.ParseRing(data)
		if err != nil {
			return fmt.Errorf("%s: %w", from, err)
		}
		src = keystore.Found{Ring: r, Kind: keystore.KindFile, Path: from}
	} else {
		src, err = keystore.Locate(o)
		if err != nil {
			return err
		}
	}
	kind := target(o, useFile)
	dest := o.DefaultFile
	if from == "" && (src.Kind == keystore.KindCredential || (src.Kind == keystore.KindFile && src.Path == o.DefaultFile)) {
		say(out, "the database key is already away from the database (%s %s)", src.Kind, src.Path)
		// Going back to 1.x removes the drop-in. Without it the service can't
		// open the credential, so a second upgrade puts it back.
		if src.Kind == keystore.KindCredential && src.Path == o.CredFile {
			if _, err := os.Stat(places.DropIn); errors.Is(err, os.ErrNotExist) {
				if err := keystore.WriteDropIn(o.Creds, places.DropIn, o.CredFile); err != nil {
					return err
				}
				say(out, "wrote the unit drop-in again, %s. Restart the service to use it: sudo systemctl restart aliaszero", places.DropIn)
			}
		}
		return removeLegacy(o, src.Ring, removeOld, out)
	}

	// Never replace a different key that is already in place.
	existing := keystore.Options{CredFile: o.CredFile, DefaultFile: o.DefaultFile, Creds: o.Creds}
	if have, err := keystore.Locate(existing); err == nil && !covers(have.Ring, src.Ring) && !replace {
		return fmt.Errorf("%s %s already holds a different key. Nothing changed. Add --replace only if you are restoring that key on purpose", have.Kind, have.Path)
	} else if err != nil && !errors.Is(err, keystore.ErrNoKey) && !replace {
		return fmt.Errorf("a key is already in place but could not be read (%w). Nothing changed. Add --replace only if you are restoring the key on purpose", err)
	}

	r := src.Ring
	if len(r.Signing) == 0 {
		r = r.WithNewSigning()
	}
	uid, gid := -1, -1
	if kind == keystore.KindFile && os.Geteuid() == 0 {
		var ok bool
		if uid, gid, ok = dbOwner(cfg.DBPath); !ok {
			return fmt.Errorf("can't tell who owns %s", cfg.DBPath)
		}
	}
	if err := storeRing(o, kind, dest, r, uid, gid); err != nil {
		return err
	}
	back, err := readBack(o, kind, dest)
	if err != nil || !covers(back, src.Ring) || !bytes.Equal(back.Signing, r.Signing) {
		return fmt.Errorf("the key did not read back the same from its new place (%v). The old key is untouched", err)
	}
	if kind == keystore.KindCredential {
		if err := keystore.WriteDropIn(o.Creds, places.DropIn, o.CredFile); err != nil {
			return err
		}
		say(out, "moved the database key into an encrypted system credential, %s", o.CredFile)
	} else {
		say(out, "moved the database key to %s (mode 0400)", dest)
	}
	if len(src.Ring.Signing) == 0 {
		say(out, "added a backup signing key. Save its public half offline: sudo aliaszero key show-signer --out signer.pub")
	}
	switch src.Kind {
	case keystore.KindEnv:
		say(out, "Remove ALIASZERO_DATA_KEY from the settings now. While it is set it wins over the new place.")
	case keystore.KindFile:
		if src.Path == cfg.DataKeyFile {
			say(out, "Remove ALIASZERO_DATA_KEY_FILE from the settings now. While it is set it wins over the new place.")
		}
	}
	say(out, "Restart the service to use it: sudo systemctl restart aliaszero")
	return removeLegacy(o, src.Ring, removeOld, out)
}

// removeLegacy deletes the 1.x key next to the database when asked, and only
// when the key in the new place opens everything it opens.
func removeLegacy(o keystore.Options, newRing seal.Ring, remove bool, out io.Writer) error {
	p := o.LegacyPath()
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	if !remove {
		say(out, "The old key is still at %s, so a 1.x binary can still start. Once you no longer need that, run: sudo aliaszero key migrate --remove-old", p)
		return nil
	}
	old, err := seal.ParseRing(data)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	// After key rotate the new ring no longer holds the 1.x key, and every
	// value is sealed with a version 2 key. The same index key shows the
	// old file belongs to this database.
	rotated := newRing.Legacy == nil && len(newRing.Keys) > 0 && bytes.Equal(newRing.Index, old.Index)
	if !covers(newRing, old) && !rotated {
		return fmt.Errorf("%s holds a key the new place does not, so it was kept", p)
	}
	if err := os.Remove(p); err != nil {
		return err
	}
	say(out, "removed the old key %s", p)
	return nil
}

func keyRotate(cfg config.Config, o keystore.Options, out io.Writer) error {
	release, err := keystore.Lock(cfg.DBPath)
	if err != nil {
		return err
	}
	defer release()
	f, err := keystore.Locate(o)
	if err != nil {
		return err
	}
	if f.Kind != keystore.KindCredential && f.Kind != keystore.KindFile {
		return fmt.Errorf("the key is in %s. Move it first: sudo aliaszero key migrate", f.Kind)
	}
	// Rotating one place while another also holds a key leaves the other
	// with the old ring, and a service that later reads it could not open
	// the database. So rotate only when one place holds the key.
	if f.Kind == keystore.KindFile && f.Path == o.KeyFile {
		if _, err := os.Stat(o.CredFile); err == nil {
			return fmt.Errorf("the key is in %s (ALIASZERO_DATA_KEY_FILE) and also in %s. Remove ALIASZERO_DATA_KEY_FILE from the settings first, then rotate. Nothing changed", f.Path, o.CredFile)
		}
	}
	if _, err := os.Stat(cfg.DBPath); err != nil {
		return fmt.Errorf("no database at %s: %w", cfg.DBPath, errNoDatabase)
	}
	uid, gid, _ := fileOwner(f.Path)
	n := f.Ring.WithNewKey()
	if err := storeRing(o, f.Kind, f.Path, n, uid, gid); err != nil {
		return err
	}
	res, err := asDBOwner(cfg.DBPath, "reseal", n)
	if err != nil {
		return fmt.Errorf("re-seal stopped, nothing in the database changed. The key holds the old and the new data key, so the service starts as before: %w", err)
	}
	retired := n.Retired()
	if err := storeRing(o, f.Kind, f.Path, retired, uid, gid); err != nil {
		return fmt.Errorf("the database is re-sealed, but the old key could not be dropped from the ring (%w). Run key rotate again later", err)
	}
	if _, err := asDBOwner(cfg.DBPath, "verify", retired); err != nil {
		return fmt.Errorf("the database does not open with the new key alone, the old key is lost: %w. Restore from a backup, see docs/RECOVERY.md", err)
	}
	say(out, "new data key %s, re-sealed %s values, old keys dropped", n.IDs()[len(n.IDs())-1], strings.TrimSpace(res))
	say(out, "AliasZero 1.x can no longer read this database. Backups made before now carry the old key and still open with your recovery key.")
	say(out, "Start the service again: sudo systemctl start aliaszero. It rewrites the recovery copy on start.")
	return nil
}

func keyRotateSigning(cfg config.Config, o keystore.Options, out io.Writer) error {
	release, err := keystore.Lock(cfg.DBPath)
	if err != nil {
		return err
	}
	defer release()
	f, err := keystore.Locate(o)
	if err != nil {
		return err
	}
	uid, gid, _ := fileOwner(f.Path)
	r := f.Ring.WithNewSigning()
	if err := storeRing(o, f.Kind, f.Path, r, uid, gid); err != nil {
		return err
	}
	sk, _ := pqc.SigningKeyFromSeed(r.Signing)
	say(out, "new backup signing key %s. Save its public half offline: sudo aliaszero key show-signer --out signer.pub", sk.Public().ID())
	say(out, "Keep the old signer.pub too, it checks the backups made before now.")
	return nil
}

// asDBOwner runs a database job as the database's owner. As root, with a
// database that belongs to the service user, it runs this binary again as
// that user and hands it the ring on stdin, so SQLite never leaves root-owned
// files the service can't write. Otherwise it runs here.
func asDBOwner(dbPath, job string, r seal.Ring) (string, error) {
	uid, gid, ok := fileOwner(dbPath)
	if os.Geteuid() != 0 || !ok || uid == 0 {
		var b strings.Builder
		err := ownerJob(dbPath, job, r, &b)
		return b.String(), err
	}
	exe, err := selfExe()
	if err != nil {
		return "", err
	}
	cmd := exec.Command(exe, "key", "_as-owner", "--db", dbPath, job)
	cmd.Stdin = bytes.NewReader(r.Marshal())
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Env = append(childEnv(), "HOME=/")
	setCredential(cmd, uid, gid)
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// selfExe finds this binary. Tests replace it.
var selfExe = os.Executable

// childEnv is the environment for the child, without settings that could
// change where it looks for a key.
func childEnv() []string {
	var e []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "ALIASZERO_") || strings.HasPrefix(kv, "CREDENTIALS_DIRECTORY=") {
			continue
		}
		e = append(e, kv)
	}
	return e
}

func ownerJobFromStdin(dbPath string, rest []string, out io.Writer) error {
	if dbPath == "" || len(rest) != 1 {
		return errors.New("internal command")
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<16))
	if err != nil {
		return err
	}
	r, err := seal.ParseRing(data)
	if err != nil {
		return err
	}
	return ownerJob(dbPath, rest[0], r, out)
}

func ownerJob(dbPath, job string, r seal.Ring, out io.Writer) error {
	sl, err := seal.NewRing(r)
	if err != nil {
		return err
	}
	st, err := store.Open(dbPath, sl)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := bgctx()
	n := 0
	if job == "reseal" {
		if n, err = st.Reseal(ctx); err != nil {
			return err
		}
	} else if job != "verify" {
		return errors.New("unknown job")
	}
	stale, err := st.Stale(ctx)
	if err != nil {
		return err
	}
	if stale != 0 {
		return fmt.Errorf("%d values are not sealed with the newest key", stale)
	}
	fmt.Fprint(out, n)
	return nil
}

func recoveryNew(outPath string, out io.Writer) error {
	if outPath == "" {
		return errors.New("usage: aliaszero key recovery-new --out FILE")
	}
	k, err := pqc.NewRecipientKey()
	if err != nil {
		return err
	}
	priv, err := k.Marshal()
	if err != nil {
		return err
	}
	if err := writeNew(outPath, priv, 0o600); err != nil {
		return err
	}
	if err := writeNew(outPath+".pub", k.Public().Marshal(), 0o644); err != nil {
		os.Remove(outPath)
		return err
	}
	say(out, "recovery key %s (ML-KEM-1024 + P-384)", k.Public().ID())
	say(out, "  private: %s  keep it offline, it opens every backup", outPath)
	say(out, "  public:  %s.pub  copy it to the server and set ALIASZERO_RECOVERY_PUBLIC_KEY", outPath)
	return nil
}

func recoverRing(recKey, signerPath, outPath string, rest []string, out io.Writer) error {
	if recKey == "" || len(rest) != 1 {
		return errors.New("usage: aliaszero key recover --recovery-key FILE [--signer FILE] [--out FILE] COPY")
	}
	k, err := readRecipientKey(recKey)
	if err != nil {
		return err
	}
	signer, err := readSigner(signerPath)
	if err != nil {
		return err
	}
	if signer == nil {
		say(out, "WARNING: no --signer given, the copy's signature was not checked")
	}
	r, err := backup.OpenRecovery(rest[0], k, signer)
	if err != nil {
		return err
	}
	if outPath == "" {
		outPath = "data.key.recovered"
	}
	if err := writeNew(outPath, r.Marshal(), 0o600); err != nil {
		return err
	}
	say(out, "wrote the key ring to %s (key ids %s). Put it in place with: sudo aliaszero key migrate --from %s", outPath, strings.Join(r.IDs(), " "), outPath)
	return nil
}

func readRecipientKey(p string) (*pqc.RecipientKey, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return pqc.ParseRecipientKey(data)
}

func readSigner(p string) (*pqc.VerifyKey, error) {
	if p == "" {
		return nil, nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return pqc.ParseVerifyKey(data)
}

// writeNew writes a file that must not exist yet.
func writeNew(p string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(p)
		return err
	}
	return f.Close()
}

// recoveryPublic reads ALIASZERO_RECOVERY_PUBLIC_KEY, or returns nil when it
// is not set.
func recoveryPublic(cfg config.Config) (*pqc.RecipientPublic, error) {
	if cfg.RecoveryPublicKey == "" {
		return nil, nil
	}
	data, err := os.ReadFile(cfg.RecoveryPublicKey)
	if err != nil {
		return nil, fmt.Errorf("ALIASZERO_RECOVERY_PUBLIC_KEY: %w", err)
	}
	p, err := pqc.ParseRecipientPublic(data)
	if err != nil {
		return nil, fmt.Errorf("ALIASZERO_RECOVERY_PUBLIC_KEY %s: %w", cfg.RecoveryPublicKey, err)
	}
	return p, nil
}

func recoveryCopyPath(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.DBPath), backup.RecoveryName)
}

// newestBackup returns when the newest backup in dir was written.
func newestBackup(dir string) (time.Time, bool) {
	list, _ := backup.List(dir)
	if len(list) == 0 {
		return time.Time{}, false
	}
	fi, err := os.Stat(list[len(list)-1])
	if err != nil {
		return time.Time{}, false
	}
	return fi.ModTime(), true
}
