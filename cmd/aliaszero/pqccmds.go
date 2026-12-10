package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/backup"
	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/keystore"
	"github.com/AlveeeRahman/AliasZero/internal/pqc"
)

func bgctx() context.Context { return context.Background() }

// backupNow writes one backup, as the service would.
func backupNow(args []string, out io.Writer, log *slog.Logger) error {
	env, _, err := flags("backup", args)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(env)
	if err != nil {
		return err
	}
	to, err := recoveryPublic(cfg)
	if err != nil {
		return err
	}
	if to == nil {
		return errors.New("set ALIASZERO_RECOVERY_PUBLIC_KEY first, backups are sealed to your offline recovery key. See docs/RECOVERY.md")
	}
	st, f, err := openStoreRing(cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()
	if len(f.Ring.Signing) == 0 {
		return errors.New("the key ring has no signing key yet, run: sudo aliaszero key migrate")
	}
	signer, err := pqc.SigningKeyFromSeed(f.Ring.Signing)
	if err != nil {
		return err
	}
	p, err := backup.Make(bgctx(), st, f.Ring, to, signer, cfg.BackupDir, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "wrote %s and %s%s, sealed to recovery key %s, signed by %s\n", p, filepath.Base(p), backup.SigExt, to.ID(), signer.Public().ID())
	return nil
}

func restoreCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	recKey := fs.String("recovery-key", "", "")
	signerPath := fs.String("signer", "", "")
	skip := fs.Bool("skip-signature", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 2 || *recKey == "" || (*signerPath == "" && !*skip) {
		return errors.New("usage: aliaszero restore --recovery-key FILE --signer FILE BACKUP FOLDER\n" +
			"  --skip-signature opens a backup without checking who made it. Use it only when the signer key is lost")
	}
	k, err := readRecipientKey(*recKey)
	if err != nil {
		return err
	}
	signer, err := readSigner(*signerPath)
	if err != nil {
		return err
	}
	if *skip {
		signer = nil
		fmt.Fprintln(out, "WARNING: the signature was not checked. Anyone with your recovery public key could have made this file")
	}
	dir := fs.Arg(1)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	db, key := filepath.Join(dir, "aliaszero.db"), filepath.Join(dir, "data.key")
	o, err := backup.Restore(fs.Arg(0), k, signer, db, key)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "restored the backup made %s\n  database: %s\n  key ring: %s (key ids %v)\n", o.Created.Format(time.RFC3339), db, key, o.Ring.IDs())
	fmt.Fprintln(out, "Next, with the service stopped: move the database into place, chown it to the service user, then run: sudo aliaszero key migrate --from "+key+" --replace")
	return nil
}

func releaseKeyNew(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("release-key-new", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	p := fs.String("out", "", "")
	if err := fs.Parse(args); err != nil || *p == "" {
		return errors.New("usage: aliaszero release-key-new --out FILE")
	}
	k, err := pqc.NewSigningKey()
	if err != nil {
		return err
	}
	if err := writeNew(*p, k.Marshal(), 0o600); err != nil {
		return err
	}
	if err := writeNew(*p+".pub", k.Public().Marshal(), 0o644); err != nil {
		os.Remove(*p)
		return err
	}
	fmt.Fprintf(out, "release signing key %s (ML-DSA-87)\n  private: %s  keep it offline\n  public:  %s.pub  publish it with the project\n", k.Public().ID(), *p, *p)
	return nil
}

func releaseSign(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("release-sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	kp := fs.String("key", "", "")
	if err := fs.Parse(args); err != nil || *kp == "" || fs.NArg() != 1 {
		return errors.New("usage: aliaszero release-sign --key FILE SHA256SUMS")
	}
	data, err := os.ReadFile(*kp)
	if err != nil {
		return err
	}
	k, err := pqc.ParseSigningKey(data)
	if err != nil {
		return err
	}
	file, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	sig, err := k.Sign(pqc.ContextRelease, file)
	if err != nil {
		return err
	}
	if err := writeNew(fs.Arg(0)+".sig", sig, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "wrote %s.sig, signed by %s\n", fs.Arg(0), k.Public().ID())
	return nil
}

// verifyRelease checks a release file against the project's public key. It
// reports false when the signature does not verify.
func verifyRelease(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-release", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pp := fs.String("pub", "", "")
	if err := fs.Parse(args); err != nil || *pp == "" || fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("usage: aliaszero verify-release --pub FILE SHA256SUMS [SHA256SUMS.sig]")
	}
	vk, err := readSigner(*pp)
	if err != nil {
		return err
	}
	file, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	sp := fs.Arg(0) + ".sig"
	if fs.NArg() == 2 {
		sp = fs.Arg(1)
	}
	sig, err := os.ReadFile(sp)
	if err != nil {
		return err
	}
	if err := vk.Verify(pqc.ContextRelease, file, sig); err != nil {
		return err
	}
	fmt.Fprintf(out, "good signature on %s from release key %s\n", fs.Arg(0), vk.ID())
	return nil
}

// keepSafe writes the recovery copy and runs the backup timer for the
// service. A missing recovery key turns both off, with a warning.
func keepSafe(ctx context.Context, cfg config.Config, st backup.Snapshotter, f keystore.Found, log *slog.Logger) error {
	to, err := recoveryPublic(cfg)
	if err != nil {
		return err
	}
	if to == nil {
		log.Warn("no recovery key set, so no recovery copy of the database key and no backups are written. See docs/RECOVERY.md")
		return nil
	}
	if len(f.Ring.Signing) == 0 {
		log.Warn("the database key has no signing key yet, so no recovery copy or backups are written. Run: sudo aliaszero key migrate")
		return nil
	}
	signer, err := pqc.SigningKeyFromSeed(f.Ring.Signing)
	if err != nil {
		return err
	}
	if err := backup.WriteRecovery(recoveryCopyPath(cfg), f.Ring, to, signer, time.Now()); err != nil {
		return fmt.Errorf("recovery copy: %w", err)
	}
	log.Info("wrote the recovery copy of the database key", "file", recoveryCopyPath(cfg), "recovery_key", to.ID(), "signer", signer.Public().ID())
	if cfg.BackupEvery == 0 {
		return nil
	}
	go func() {
		run := func() {
			p, err := backup.Make(ctx, st, f.Ring, to, signer, cfg.BackupDir, time.Now())
			if err != nil {
				log.Error("backup", "err", err)
				return
			}
			n, _ := backup.Prune(cfg.BackupDir, cfg.BackupKeep)
			log.Info("backup written", "file", p, "removed_old", n)
		}
		if last, ok := newestBackup(cfg.BackupDir); !ok || time.Since(last) >= cfg.BackupEvery {
			run()
		}
		t := time.NewTicker(cfg.BackupEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				run()
			}
		}
	}()
	return nil
}
