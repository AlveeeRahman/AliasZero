package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/AlveeeRahman/AliasZero/internal/outqueue"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/keystore"
	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/AlveeeRahman/AliasZero/internal/pqc"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// DefaultEnvFile is read when it exists. Variables set in the environment
// win over the file.
const DefaultEnvFile = "/etc/aliaszero/env"

// loadConfig reads the settings from the environment, and from envFile when
// it can be read.
func loadConfig(envFile string) (config.Config, error) {
	if envFile == "" {
		return config.Load(nil)
	}
	file, err := config.ReadEnvFile(envFile)
	if errors.Is(err, os.ErrNotExist) && envFile == DefaultEnvFile {
		return config.Load(nil)
	}
	if err != nil {
		return config.Config{}, err
	}
	return config.Load(config.WithFile(file))
}

// flags parses "--env FILE" and returns the remaining arguments.
func flags(name string, args []string) (string, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	env := fs.String("env", DefaultEnvFile, "settings file, read as KEY=value lines")
	if err := fs.Parse(args); err != nil {
		return "", nil, err
	}
	return *env, fs.Args(), nil
}

// openStore opens the database the service already made. It never makes a
// new database or key: a typo in the path, or running from the wrong
// directory, would otherwise start an empty database that the service never
// reads. As root it reads the key first, which may be an encrypted credential
// only root can open, then becomes the database's owner before it opens the
// database, so SQLite never leaves root-owned files the service can't write.
func openStore(cfg config.Config, log *slog.Logger) (*store.Store, error) {
	st, _, err := openStoreRing(cfg, log)
	return st, err
}

func openStoreRing(cfg config.Config, log *slog.Logger) (*store.Store, keystore.Found, error) {
	if _, err := os.Stat(cfg.DBPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			hint := "the service makes it on first start"
			if !filepath.IsAbs(cfg.DBPath) {
				hint = "the path is relative to this directory. Set ALIASZERO_DB_PATH=/var/lib/aliaszero/aliaszero.db in the settings file"
			}
			return nil, keystore.Found{}, fmt.Errorf("no database at %s yet, %s: %w", cfg.DBPath, hint, errNoDatabase)
		}
		return nil, keystore.Found{}, err
	}
	f, err := keystore.Locate(keyOptions(cfg))
	if errors.Is(err, keystore.ErrNoKey) {
		return nil, keystore.Found{}, fmt.Errorf("database key: %w. Restore it from your backup or the recovery copy (docs/RECOVERY.md), without it the database cannot be read", err)
	}
	if err != nil {
		return nil, keystore.Found{}, err
	}
	if os.Geteuid() == 0 {
		if uid, gid, ok := fileOwner(cfg.DBPath); ok && uid != 0 {
			if err := dropTo(uid, gid); err != nil {
				return nil, keystore.Found{}, fmt.Errorf("become the database owner: %w", err)
			}
		}
	}
	sl, err := seal.NewRing(f.Ring)
	if err != nil {
		return nil, keystore.Found{}, err
	}
	st, err := store.Open(cfg.DBPath, sl)
	return st, f, err
}

var errNoDatabase = errors.New("no database")

// manage runs the commands that read or change conversations.
func manage(cmd string, args []string, out io.Writer, log *slog.Logger) error {
	env, rest, err := flags(cmd, args)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(env)
	if err != nil {
		return err
	}
	st, err := openStore(cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()

	switch cmd {
	case "threads":
		list, err := st.List(ctx, 200)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "no conversations yet")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSTATUS\tCUSTOMER\tSUPPORT ADDRESS\tMESSAGES\tLAST MESSAGE")
		for _, t := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", shortID(t.ID), t.Status, redact.Email(t.CustomerAddr), t.Alias, t.Messages, t.UpdatedAt.Local().Format("2006-01-02 15:04"))
		}
		return tw.Flush()
	case "revoke", "reopen":
		if len(rest) != 1 {
			return fmt.Errorf("usage: aliaszero %s <conversation id from aliaszero threads>", cmd)
		}
		status := store.StatusRevoked
		if cmd == "reopen" {
			status = store.StatusOpen
		}
		t, err := st.SetStatus(ctx, rest[0], status)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return fmt.Errorf("no conversation starts with %s, see aliaszero threads", rest[0])
		case errors.Is(err, store.ErrAmbiguous):
			return fmt.Errorf("more than one conversation starts with %s, give more characters", rest[0])
		case err != nil:
			return err
		}
		if status == store.StatusRevoked {
			fmt.Fprintf(out, "closed %s with %s. Its reply address no longer works, and new mail from them starts a fresh conversation.\n", shortID(t.ID), redact.Email(t.CustomerAddr))
		} else {
			fmt.Fprintf(out, "reopened %s with %s. Replies work again.\n", shortID(t.ID), redact.Email(t.CustomerAddr))
		}
		return nil
	case "revoke-customer":
		if len(rest) != 1 || !strings.Contains(rest[0], "@") {
			return errors.New("usage: aliaszero revoke-customer <customer address>")
		}
		n, err := st.RevokeCustomer(ctx, rest[0])
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "closed %d open conversation(s) with %s\n", n, redact.Email(rest[0]))
		return nil
	case "suppressed":
		list, err := st.ListSuppressed(ctx)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "no stopped addresses")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ADDRESS\tREASON\tSINCE")
		for _, s := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", redact.Email(s.Addr), s.Reason, s.At.Local().Format("2006-01-02 15:04"))
		}
		return tw.Flush()
	case "unsuppress":
		if len(rest) != 1 || !strings.Contains(rest[0], "@") {
			return errors.New("usage: aliaszero unsuppress <customer address>")
		}
		ok, err := st.Unsuppress(ctx, rest[0])
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s is not stopped, see aliaszero suppressed", redact.Email(rest[0]))
		}
		fmt.Fprintf(out, "replies and new mails to %s work again\n", redact.Email(rest[0]))
		return nil
	case "held":
		list, err := st.ListQuarantine(ctx)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "no held mail")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSENDER (UNVERIFIED)\tSUPPORT ADDRESS\tREASON\tHELD SINCE\tSTATE")
		for _, h := range list {
			state := "held"
			if h.Released {
				state = "released, waiting for the service"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", h.ID, redact.Email(h.Sender), h.Alias, h.Reason, h.At.Local().Format("2006-01-02 15:04"), state)
		}
		return tw.Flush()
	case "failures":
		list, err := st.ListFailures(ctx, 50)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "no failed sends in the last 30 days")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "WHEN\tKIND\tTO\tPROVIDER'S ANSWER")
		for _, f := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.At.Local().Format("2006-01-02 15:04"), f.Kind, redact.Email(f.Rcpt), f.Reason)
		}
		return tw.Flush()
	case "domains":
		return domainsCmd(ctx, cfg, st, rest, out)
	case "addresses":
		if len(rest) > 0 {
			return addressesCmd(ctx, cfg, st, rest, out)
		}
		d, err := readDirectory(ctx, cfg, st)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SUPPORT ADDRESS\tSTATE\tSINCE\tFORWARDS TO")
		for _, addr := range d.supportAddressList(cfg) {
			state, err := st.AliasState(ctx, addr)
			if err != nil {
				return err
			}
			since := ""
			if state == store.AliasOn {
				state = "on"
			} else if l, err := st.ListAliasStates(ctx); err == nil {
				for _, e := range l {
					if strings.EqualFold(e.Alias, addr) {
						since = e.Since.Local().Format("2006-01-02 15:04")
					}
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", addr, state, since, forwardsTo(cfg, d, addr))
		}
		return tw.Flush()
	case "pause", "disable", "enable":
		if len(rest) != 1 {
			return fmt.Errorf("usage: aliaszero %s <support address>", cmd)
		}
		d, err := readDirectory(ctx, cfg, st)
		if err != nil {
			return err
		}
		alias := strings.ToLower(strings.TrimSpace(rest[0]))
		if !slices.Contains(d.supportAddressList(cfg), alias) {
			return fmt.Errorf("%s is not one of the support addresses, see aliaszero addresses", rest[0])
		}
		state, done := store.AliasOn, "%s forwards mail again. Mail held while it was paused stays in aliaszero held.\n"
		switch cmd {
		case "pause":
			state, done = store.AliasPaused, "%s is paused. New mail to it is held, see aliaszero held.\n"
		case "disable":
			state, done = store.AliasDisabled, "%s is disabled. New mail to it is refused, and the sender gets a bounce.\n"
		}
		if err := st.SetAliasState(ctx, alias, state); err != nil {
			return err
		}
		fmt.Fprintf(out, done, alias)
		return nil
	case "block", "unblock":
		v := ""
		if len(rest) == 1 {
			v = store.NormalizeBlock(rest[0])
		}
		if v == "" {
			return fmt.Errorf("usage: aliaszero %s <address, or @domain for a whole domain>", cmd)
		}
		shown := v
		if !strings.HasPrefix(v, "@") {
			shown = redact.Email(v)
		}
		if cmd == "unblock" {
			ok, err := st.RemoveBlock(ctx, v)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%s is not blocked, see aliaszero blocks", shown)
			}
			fmt.Fprintf(out, "mail from %s is forwarded again\n", shown)
			return nil
		}
		added, err := st.AddBlock(ctx, v)
		if err != nil {
			return err
		}
		if !added {
			fmt.Fprintf(out, "%s was already blocked\n", shown)
			return nil
		}
		fmt.Fprintf(out, "blocked %s. Its mail is dropped without a bounce.\n", shown)
		return nil
	case "blocks":
		list, err := st.ListBlocks(ctx)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "no blocked senders")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SENDER\tMAILS DROPPED\tSINCE")
		for _, b := range list {
			shown := b.Sender
			if !strings.HasPrefix(shown, "@") {
				shown = redact.Email(shown)
			}
			fmt.Fprintf(tw, "%s\t%d\t%s\n", shown, b.Hits, b.Since.Local().Format("2006-01-02 15:04"))
		}
		return tw.Flush()
	case "queue":
		if len(rest) == 2 && rest[0] == "retry" {
			ok, err := st.RetryQueued(ctx, rest[1])
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no queued mail %s, see aliaszero queue", rest[1])
			}
			fmt.Fprintf(out, "queued mail %s will be tried again within a minute\n", strings.ToLower(strings.TrimSpace(rest[1])))
			return nil
		}
		if len(rest) == 2 && rest[0] == "drop" {
			ok, err := st.DropQueued(ctx, rest[1])
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no queued mail %s, see aliaszero queue", rest[1])
			}
			fmt.Fprintf(out, "removed queued mail %s, it will not be sent\n", strings.ToLower(strings.TrimSpace(rest[1])))
			return nil
		}
		if len(rest) != 0 {
			return errors.New("usage: aliaszero queue [retry <id> | drop <id>]")
		}
		list, err := st.DueQueued(ctx, outqueue.Stopped.Add(time.Hour), 500)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "no mail waiting to be sent")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tTO\tQUEUED\tTRIES\tNEXT TRY\tLAST ANSWER")
		for _, q := range list {
			next := q.Next.Local().Format("2006-01-02 15:04")
			if !q.Next.Before(outqueue.Stopped) {
				next = "stopped, see queue retry"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", q.ID, redact.Email(q.Rcpt), q.Created.Local().Format("2006-01-02 15:04"), q.Tries, next, q.LastError)
		}
		return tw.Flush()
	case "release", "drop":
		if len(rest) != 1 {
			return fmt.Errorf("usage: aliaszero %s <id from aliaszero held>", cmd)
		}
		do, done := st.ReleaseQuarantine, "released %s, the service forwards it within a minute, marked Unverified\n"
		if h, err := st.Quarantined(ctx, strings.ToLower(strings.TrimSpace(rest[0]))); err == nil && h.Reason != "dmarc" {
			done = "released %s, the service forwards it within a minute\n"
		}
		if cmd == "drop" {
			do, done = st.DropQuarantine, "deleted held mail %s\n"
		}
		ok, err := do(ctx, rest[0])
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("no held mail %s, see aliaszero held", rest[0])
		}
		fmt.Fprintf(out, done, strings.ToLower(strings.TrimSpace(rest[0])))
		return nil
	}
	return fmt.Errorf("unknown command %s", cmd)
}

// probeSMTP connects to the SMTP relay without sending. Tests replace it.
var probeSMTP = func(ctx context.Context, r smtpout.Relay) (smtpout.TLSInfo, error) { return r.Probe(ctx) }

func shortID(id string) string {
	if len(id) > 10 {
		return id[:10]
	}
	return id
}

// doctor checks the settings, the key and the database, then looks up the
// domain's mail records. Problems with the first three fail. The DNS lookups
// only warn, because they depend on outside servers and on setup steps that
// may not be done yet.
func doctor(args []string, out io.Writer, log *slog.Logger, lookup dnsLookup) (failed bool) {
	say := func(level, msg string, a ...any) {
		fmt.Fprintf(out, "%-4s %s\n", level, fmt.Sprintf(msg, a...))
		if level == "FAIL" {
			failed = true
		}
	}
	env, _, err := flags("doctor", args)
	if err != nil {
		say("FAIL", "%v", err)
		return
	}
	cfg, err := loadConfig(env)
	if err != nil {
		say("FAIL", "settings: %v", err)
		return
	}
	say("ok", "settings load, %d support address(es), %d owner mailbox(es), %d address(es) with an inbox of their own", len(cfg.Aliases), len(cfg.Owners), len(cfg.Inboxes))
	if !cfg.RequireDKIM {
		say("WARN", "ALIASZERO_REQUIRE_DKIM is off, anyone who can forge your From address could reply as support")
	}
	if len(cfg.Secret) < 32 {
		say("FAIL", "ALIASZERO_SECRET is shorter than 32 characters, the Worker refuses it")
	}
	if fi, err := os.Stat(env); err == nil && fi.Mode().Perm()&0o007 != 0 {
		say("FAIL", "%s can be read by every user (mode %v), run: chmod 640 %s", env, fi.Mode().Perm(), env)
	}
	domains := cfg.Domains()
	st, found, err := openStoreRing(cfg, log)
	if errors.Is(err, errNoDatabase) && filepath.IsAbs(cfg.DBPath) {
		say("ok", "no database at %s yet, the service makes it and its key on first start", cfg.DBPath)
	} else if err != nil {
		say("FAIL", "database: %v", err)
	} else {
		keyReport(cfg, st, found, say)
		list, err := st.List(context.Background(), 1)
		if err != nil {
			say("FAIL", "database: %v", err)
		} else {
			say("ok", "database opens with its key (%s)", plural(len(list) > 0, "has conversations", "empty so far"))
		}
		addrs := []string{}
		if d, err := readDirectory(context.Background(), cfg, st); err != nil {
			say("FAIL", "domains and support addresses in the database: %v", err)
		} else {
			domains, addrs = d.domains, d.supportAddressList(cfg)
			if n := len(d.domains) - len(cfg.Domains()); n > 0 || len(d.addrs) > 0 {
				say("ok", "the database adds %d domain(s) and %d support address(es), see aliaszero domains and aliaszero addresses", n, len(d.addrs))
			}
		}
		if cfg.PGP && cfg.PGPRelayKey {
			relayKeyCheck(cfg, st, addrs, say)
		}
		if n, oldest, err := st.QueueStats(context.Background()); err != nil {
			say("WARN", "could not read the outgoing queue: %v", err)
		} else if n > 0 {
			say("WARN", "%d outgoing mails wait in the queue, the oldest since %s. See aliaszero queue", n, oldest.Local().Format("2006-01-02 15:04"))
		}
		st.Close()
	}
	files := ownerKeyFiles(cfg)
	if cfg.PGP && (cfg.PGPRelayKey || len(files) > 0) {
		// A mailbox without a key gets plain forwards, and with the relay key
		// on, mail customers encrypted reaches it decrypted.
		boxes := []string{}
		if cfg.ForwardTo != "" && forwardsReach(cfg, cfg.ForwardTo) {
			boxes = append(boxes, cfg.ForwardTo)
		}
		for _, in := range cfg.Inboxes {
			if !slices.Contains(boxes, in.Owners[0]) {
				boxes = append(boxes, in.Owners[0])
			}
		}
		for _, box := range boxes {
			if files[box] == "" {
				say("WARN", "no owner key for %s (ALIASZERO_PGP_OWNER_KEY or ALIASZERO_PGP_INBOX_KEYS), so forwards to it go out as plain text, and mail customers encrypt to the relay reaches you decrypted there", box)
			}
		}
	}
	if cfg.EncryptedReplies == "pass" {
		say("WARN", "ALIASZERO_ENCRYPTED_REPLIES=pass: encrypted replies the relay can't open go out unchanged, and the relay can't check them for your private address")
	}

	if cfg.PGP {
		boxes := make([]string, 0, len(files))
		for box := range files {
			boxes = append(boxes, box)
		}
		slices.Sort(boxes)
		for _, box := range boxes {
			k, err := pgp.LoadKeyFile(files[box], time.Now())
			switch {
			case err != nil:
				say("FAIL", "owner PGP key for %s, %s: %v", box, files[box], err)
			case !k.Expires(time.Now()).IsZero() && time.Until(k.Expires(time.Now())) < 30*24*time.Hour:
				say("WARN", "owner PGP key %s for %s runs out on %s. After that forwards to it go out plain until you renew it", k.Fingerprint(), box, k.Expires(time.Now()).Format("2006-01-02"))
			default:
				say("ok", "owner PGP key %s can encrypt forwards to %s", k.Fingerprint(), box)
			}
		}
	}
	if cfg.PGP && cfg.PGPWKD {
		say("ok", "replies are encrypted when the customer publishes a key, try: aliaszero wkd someone@example.org")
	}

	// Each domain needs its own MX, DMARC and MTA-STS records.
	for _, dom := range domains {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		mx, mxErr := lookup.MX(ctx, dom)
		switch err := mxErr; {
		case err != nil:
			say("WARN", "could not look up MX for %s: %v", dom, err)
		case !anySuffix(mx, ".mx.cloudflare.net."):
			say("WARN", "MX for %s does not point to Cloudflare Email Routing, so mail will not reach the Worker", dom)
		default:
			say("ok", "MX for %s points to Cloudflare Email Routing", dom)
		}
		if p, err := txtStarting(ctx, lookup, "_dmarc."+dom, "v=DMARC1"); err != nil || p == "" {
			say("WARN", "no DMARC record at _dmarc.%s, add one with p=none first, see docs/SETUP.md", dom)
		} else if !strings.Contains(strings.ReplaceAll(p, " ", ""), "p=reject") {
			say("WARN", "DMARC for %s is not p=reject yet. Once reports pass, tighten it so nobody else can send as your domain", dom)
		} else {
			say("ok", "DMARC for %s is p=reject", dom)
		}
		mtaSTSCheck(ctx, dom, lookup, mx, mxErr, say)
		if cfg.CanRelay() {
			senderAuthCheck(ctx, dom, cfg.SMTPHost, lookup, say)
		}
		cancel()
	}
	if cfg.CanDirect() {
		directDoctor(cfg, domains, lookup, say)
	}
	if cfg.CanRelay() {
		relayDoctor(cfg, log, say)
	}
	if cfg.Send == "auto" && cfg.CanDirect() && cfg.CanRelay() {
		mode, why := pickSend(cfg, lookup)
		say("ok", "ALIASZERO_SEND=auto would send by %s now: %s", mode, why)
	}
	lineDoctor(cfg, say)
	pipeDoctor(cfg, say, lookup)
	if failed {
		fmt.Fprintln(out, "Fix the FAIL lines before starting the service. WARN lines do not stop mail.")
	} else {
		fmt.Fprintln(out, "No blocking problems. WARN lines do not stop mail.")
	}
	return failed
}

// keyReport says where the database key is, which keys it holds, and how
// the recovery copy and backups stand.
func keyReport(cfg config.Config, st *store.Store, f keystore.Found, say func(level, msg string, a ...any)) {
	where := string(f.Kind)
	if f.Path != "" {
		where += " " + f.Path
	}
	say("ok", "database key: %s, keys %s", where, strings.Join(f.Ring.IDs(), " "))
	switch f.Kind {
	case keystore.KindLegacy:
		say("WARN", "the database key is still in the 1.x place next to the database. Move it with: sudo aliaszero key migrate")
	case keystore.KindEnv:
		say("WARN", "the database key comes from ALIASZERO_DATA_KEY. Any process that can read this service's environment can read it")
	}
	if f.Kind != keystore.KindLegacy {
		if lp := keyOptions(cfg).LegacyPath(); lp != f.Path {
			if _, err := os.Stat(lp); err == nil {
				say("WARN", "%s still holds the old key. Once the service runs from the new place, remove it with: sudo aliaszero key migrate --remove-old", lp)
			}
		}
	}
	if n, err := st.Stale(context.Background()); err == nil && n > 0 {
		say("WARN", "%d stored values are sealed with an older key. Re-seal them with: sudo aliaszero key rotate", n)
	}
	if len(f.Ring.Signing) == 0 {
		say("WARN", "the key has no backup signing key yet, so backups and the recovery copy are off. Add one with: sudo aliaszero key migrate")
	} else if k, err := pqc.SigningKeyFromSeed(f.Ring.Signing); err == nil {
		say("ok", "backups are signed with ML-DSA-87 key %s", k.Public().ID())
	}
	rec, err := recoveryPublic(cfg)
	switch {
	case err != nil:
		say("FAIL", "%v", err)
		return
	case rec == nil:
		say("WARN", "ALIASZERO_RECOVERY_PUBLIC_KEY is not set, so there are no backups and no recovery copy of the key. See docs/RECOVERY.md")
		return
	}
	say("ok", "backups and the recovery copy are sealed to ML-KEM-1024+P-384 key %s", rec.ID())
	if _, err := os.Stat(recoveryCopyPath(cfg)); err != nil {
		say("WARN", "no recovery copy at %s yet, the service writes it when it starts", recoveryCopyPath(cfg))
	}
	if cfg.BackupEvery == 0 {
		say("WARN", "ALIASZERO_BACKUP_EVERY=0, timed backups are off")
		return
	}
	if t, ok := newestBackup(cfg.BackupDir); !ok {
		say("WARN", "no backup in %s yet. Make one now with: sudo aliaszero backup", cfg.BackupDir)
	} else if age := time.Since(t); age > 2*cfg.BackupEvery+time.Hour {
		say("WARN", "the newest backup in %s is %s old", cfg.BackupDir, age.Round(time.Minute))
	} else {
		say("ok", "newest backup is %s old", age.Round(time.Minute))
	}
}

// fetchPolicy gets a domain's MTA-STS policy the way a sender does. Tests
// replace it.
var fetchPolicy = func(ctx context.Context, domain string) (mtasts.Policy, error) {
	return mtasts.Fetch(ctx, nil, domain)
}

// mtaSTSCheck checks the MTA-STS record, the policy file it points to, that
// the policy names every MX host, and the TLS reporting record.
func mtaSTSCheck(ctx context.Context, domain string, lookup dnsLookup, mx []string, mxErr error, say func(level, msg string, a ...any)) {
	rec, _ := txtStarting(ctx, lookup, "_mta-sts."+domain, "v=STSv1")
	switch id, err := mtasts.RecordID(rec); {
	case rec == "":
		say("WARN", "no MTA-STS record at _mta-sts.%s, senders may fall back to plain SMTP. Run: aliaszero mta-sts --domain %s", domain, domain)
	case err != nil:
		say("WARN", "the MTA-STS record at _mta-sts.%s is broken: %v. Run: aliaszero mta-sts --domain %s", domain, err, domain)
	default:
		p, err := fetchPolicy(ctx, domain)
		if err != nil {
			say("WARN", "MTA-STS record id %s found, but the policy at %s can't be used: %v. Senders treat this as no MTA-STS", id, mtasts.URL(domain), err)
			break
		}
		var missing []string
		if mxErr == nil {
			for _, h := range mx {
				if !p.Covers(h) {
					missing = append(missing, strings.TrimSuffix(h, "."))
				}
			}
		}
		switch {
		case len(missing) > 0 && p.Mode == mtasts.ModeEnforce:
			say("FAIL", "the MTA-STS policy is in enforce mode but does not list MX %s, so senders that check MTA-STS will not deliver there. Run: aliaszero mta-sts --domain %s --mode enforce", strings.Join(missing, ", "), domain)
		case len(missing) > 0:
			say("WARN", "the MTA-STS policy does not list MX %s. Fix it before you switch to enforce", strings.Join(missing, ", "))
		case p.Mode == mtasts.ModeNone:
			say("WARN", "the MTA-STS policy is mode none, so senders drop MTA-STS for this domain")
		case p.Mode == mtasts.ModeTesting:
			say("ok", "MTA-STS policy id %s in testing mode covers every MX. Senders report TLS problems and still deliver. Switch to enforce once the reports are clean", id)
		default:
			say("ok", "MTA-STS policy id %s in enforce mode covers every MX", id)
		}
	}
	rpt, _ := txtStarting(ctx, lookup, "_smtp._tls."+domain, "v=TLSRPTv1")
	if rpt == "" {
		say("WARN", "no TLS-RPT record at _smtp._tls.%s, you will not hear about TLS failures. Run: aliaszero mta-sts --domain %s", domain, domain)
	} else if rua, err := mtasts.ReportAddresses(rpt); err != nil {
		say("WARN", "the TLS-RPT record at _smtp._tls.%s is broken: %v", domain, err)
	} else {
		say("ok", "TLS reports go to %s", strings.Join(rua, ", "))
	}
}

// sendingProvider says where an SMTP relay keeps a domain's DKIM key and
// SPF record. Each comes from the provider's own setup page. A provider
// that picks a random record name, or one this list does not know, gets
// only the generic SPF checks.
type sendingProvider struct {
	name  string
	dkim  []string // DKIM names under the domain, any one is enough, none if they are random
	spf   string   // where the provider's SPF record lives ("" = the domain itself)
	inc   []string // the include: it must carry, any one is enough, none if the name is random
	notes []string // what the user has to look at instead of a random DKIM name, %s is the domain
}

// sesHost reports whether host is an Amazon SES SMTP endpoint: the public
// ones, email-smtp.REGION.amazonaws.com, their email-smtp-fips and api.aws
// forms (docs.aws.amazon.com/general/latest/gr/ses.html), and a VPC endpoint,
// which puts a label of its own in front. SES Mail Manager endpoints have
// other names and are not counted.
func sesHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !strings.HasSuffix(h, ".amazonaws.com") && !strings.HasSuffix(h, ".api.aws") {
		return false
	}
	labels := strings.Split(h, ".")
	return slices.Contains(labels, "email-smtp") || slices.Contains(labels, "email-smtp-fips")
}

// sesAccountFault reports whether an Amazon SES refusal is about the account
// or the sending domain: sending paused, an identity that is not verified,
// which in the sandbox can be the recipient, a broken MAIL FROM domain or
// configuration set, or an IAM policy that does not allow it. The texts are
// from docs.aws.amazon.com/ses/latest/dg, troubleshoot-smtp.html and
// troubleshoot-error-messages.html, and the two "sending" ones are what users
// report. SES gives them as a 554 to the message, although no mail would get
// through.
func sesAccountFault(te *textproto.Error) bool {
	msg := strings.TrimPrefix(strings.ToLower(te.Msg), "message rejected: ")
	for _, s := range []string{"access denied", "email address is not verified", "account is paused",
		"sending paused", "sending suspended", "mail from domain is not verified"} {
		if strings.HasPrefix(msg, s) {
			return true
		}
	}
	// SES puts the name of the set in the middle.
	return strings.HasPrefix(msg, "configuration set ") && strings.Contains(msg, "does not exist")
}

func providerFor(smtpHost string) (sendingProvider, bool) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(smtpHost), "."))
	switch {
	case h == "resend.com" || strings.HasSuffix(h, ".resend.com"):
		// resend.com/docs/knowledge-base/cloudflare: TXT resend._domainkey,
		// MX and TXT "v=spf1 include:amazonses.com ~all" on send. Domains on
		// Resend Forge point send at send.forge.rmta.net with a CNAME, which
		// answers with "v=spf1 include:_spf.forge.rmta.net ~all".
		return sendingProvider{name: "Resend", dkim: []string{"resend._domainkey"}, spf: "send", inc: []string{"include:_spf.forge.rmta.net", "include:amazonses.com"}}, true
	case h == "sendgrid.net" || strings.HasSuffix(h, ".sendgrid.net"):
		// SendGrid domain authentication: CNAME s1._domainkey (automated
		// security) or TXT m1._domainkey. The SPF host em#### is random.
		return sendingProvider{name: "SendGrid", dkim: []string{"s1._domainkey", "m1._domainkey"}}, true
	case h == "mailjet.com" || strings.HasSuffix(h, ".mailjet.com"):
		// dev.mailjet.com: TXT mailjet._domainkey, SPF include:spf.mailjet.com.
		return sendingProvider{name: "Mailjet", dkim: []string{"mailjet._domainkey"}, inc: []string{"include:spf.mailjet.com"}}, true
	case sesHost(h):
		// Easy DKIM: three CNAMEs at TOKEN._domainkey with random tokens. SPF
		// goes on a MAIL FROM subdomain the user names, and is optional.
		return sendingProvider{name: "Amazon SES", notes: []string{
			"Amazon SES picks random names for the DKIM records of %s, so this check can't look them up. Open the domain in the SES console, in the Region of your SMTP host, and check that it and its DKIM show as verified",
			"with Amazon SES, SPF for %s goes on the custom MAIL FROM subdomain if you set one up. Without one, DMARC passes on DKIM alone",
			"Amazon SES mails the bounce of a reply back to a reply address on %s, and AliasZero passes it on to you. Keep Email Feedback Forwarding on for the domain in the SES console",
			"Amazon SES can keep a suppression list for your account. It accepts mail to an address on the list but doesn't deliver it. Check in the SES console that your own mailbox is not on the list, or no mail to %s reaches you. The page Sending mail in the docs shows how SES can tell you directly",
		}}, true
	}
	return sendingProvider{}, false
}

// senderAuthCheck checks that replies sent through the SMTP relay can pass
// SPF and DKIM for the domain. It only warns: DNS can be slow to update, and
// DMARC needs just one of the two to pass and line up.
func senderAuthCheck(ctx context.Context, dom, smtpHost string, lookup dnsLookup, say func(level, msg string, a ...any)) {
	prov, known := providerFor(smtpHost)
	if known && prov.spf != "" {
		spfRecordCheck(ctx, prov.spf+"."+dom, prov, true, lookup, say)
	}
	// The domain's own SPF record matters for every provider: two records
	// there break SPF for everything sent as the domain.
	spfRecordCheck(ctx, dom, prov, known && prov.spf == "" && len(prov.inc) > 0, lookup, say)

	if !known {
		say("WARN", "cannot tell where %s keeps the DKIM key for %s, check that your provider shows the domain as verified", smtpHost, dom)
		return
	}
	if len(prov.dkim) == 0 {
		for _, n := range prov.notes {
			say("note", n, dom)
		}
		return
	}
	var tried []string
	for _, sel := range prov.dkim {
		name := sel + "." + dom
		tried = append(tried, name)
		key, err := dkimKey(ctx, lookup, name)
		if err != nil || key == nil {
			continue
		}
		if *key == "" {
			say("WARN", "the DKIM key at %s is revoked (empty p=), so %s cannot sign for %s", name, prov.name, dom)
		} else {
			say("ok", "DKIM key for %s found at %s", prov.name, name)
		}
		return
	}
	say("WARN", "no DKIM key for %s at %s, replies from %s will fail DKIM. Add the record your %s dashboard shows", prov.name, strings.Join(tried, " or "), dom, prov.name)
}

// spfRecordCheck looks at the SPF record at name. must says whether a
// missing record is a problem (true when the provider needs it there).
func spfRecordCheck(ctx context.Context, name string, prov sendingProvider, must bool, lookup dnsLookup, say func(level, msg string, a ...any)) {
	recs, err := lookup.TXT(ctx, name)
	var spf []string
	for _, r := range recs {
		if f := strings.Fields(strings.ToLower(r)); len(f) > 0 && f[0] == "v=spf1" {
			spf = append(spf, f[0]+" "+strings.Join(f[1:], " "))
		}
	}
	switch {
	case len(spf) > 1:
		// RFC 7208 section 4.5: more than one record is a permerror.
		say("WARN", "%s has %d SPF records. SPF then fails for every message, merge them into one", name, len(spf))
		return
	case len(spf) == 0:
		if must {
			if err != nil {
				say("WARN", "could not read the SPF record at %s: %v", name, err)
			} else {
				if len(prov.inc) > 0 {
					say("WARN", "no SPF record at %s, %s needs one with %s", name, prov.name, strings.Join(prov.inc, " or "))
				} else {
					say("WARN", "no SPF record at %s, %s needs one there", name, prov.name)
				}
			}
		}
		return
	}
	terms := strings.Fields(spf[0])
	for _, t := range terms[1:] {
		if t == "all" || t == "+all" {
			say("WARN", "the SPF record at %s ends in %s, which lets any server send as this domain. Use ~all or -all", name, t)
			return
		}
	}
	if len(prov.inc) == 0 || !must {
		return
	}
	for _, t := range terms[1:] {
		for _, inc := range prov.inc {
			if strings.TrimLeft(t, "+") == inc {
				say("ok", "SPF at %s includes %s", name, strings.TrimPrefix(inc, "include:"))
				return
			}
		}
	}
	want := make([]string, len(prov.inc))
	for i, inc := range prov.inc {
		want[i] = strings.TrimPrefix(inc, "include:")
	}
	say("WARN", "the SPF record at %s does not include %s, so %s replies fail SPF", name, strings.Join(want, " or "), prov.name)
}

// dkimKey returns the p= value of a DKIM key record at name, nil when there
// is none. An empty value means the key was revoked (RFC 6376 section 3.6.1).
// TXT lookups follow a CNAME, which is how some providers publish the key.
func dkimKey(ctx context.Context, lookup dnsLookup, name string) (*string, error) {
	recs, err := lookup.TXT(ctx, name)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		for _, tag := range strings.Split(r, ";") {
			k, v, ok := strings.Cut(tag, "=")
			if ok && strings.TrimSpace(k) == "p" {
				v = strings.Join(strings.Fields(v), "")
				return &v, nil
			}
		}
	}
	return nil, nil
}

type dnsLookup interface {
	MX(ctx context.Context, name string) ([]string, error)
	TXT(ctx context.Context, name string) ([]string, error)
}

type netLookup struct{ r *net.Resolver }

func (n netLookup) MX(ctx context.Context, name string) ([]string, error) {
	mx, err := n.r.LookupMX(ctx, name)
	var hosts []string
	for _, m := range mx {
		hosts = append(hosts, strings.ToLower(m.Host))
	}
	return hosts, err
}

func (n netLookup) Host(ctx context.Context, name string) ([]string, error) {
	return n.r.LookupHost(ctx, name)
}

func (n netLookup) Addr(ctx context.Context, ip string) ([]string, error) {
	return n.r.LookupAddr(ctx, ip)
}

func (n netLookup) TXT(ctx context.Context, name string) ([]string, error) {
	return n.r.LookupTXT(ctx, name)
}

func txtStarting(ctx context.Context, l dnsLookup, name, prefix string) (string, error) {
	recs, err := l.TXT(ctx, name)
	if err != nil {
		return "", err
	}
	for _, r := range recs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), strings.ToLower(prefix)) {
			return r, nil
		}
	}
	return "", nil
}

func anySuffix(hosts []string, suffix string) bool {
	for _, h := range hosts {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

// forwardsReach reports whether any support address forwards to box: an
// address without an inbox of its own forwards to ALIASZERO_FORWARD_TO.
func forwardsReach(cfg config.Config, box string) bool {
	if box != cfg.ForwardTo {
		for _, in := range cfg.Inboxes {
			if in.Owners[0] == box {
				return true
			}
		}
		return false
	}
	return len(cfg.Inboxes) < len(cfg.Aliases)
}

func plural(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

// many collects a flag given more than once, such as --alias and --inbox.
type many []string

func (m *many) String() string     { return strings.Join(*m, "; ") }
func (m *many) Set(v string) error { *m = append(*m, v); return nil }

// initEnv prints a starting settings file with a fresh shared secret, filled
// in from the answers given as flags. It never writes a file itself. --alias
// and --inbox can be given as often as needed, one support address each.
func initEnv(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	domain := fs.String("domain", "", "your domain, for example example.com")
	var aliases, inboxes many
	fs.Var(&aliases, "alias", `a support address as customers see it, for example "Example Support <support@example.com>". Give it once for each address`)
	owners := fs.String("owners", "", "the mailboxes you reply from, separated by commas")
	fs.Var(&inboxes, "inbox", `give one address its own mailbox, for example founder@example.com=you@mail.example. Give it once for each address`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *domain == "" || len(aliases) == 0 || *owners == "" {
		return errors.New(`usage: aliaszero init --domain yourdomain --alias "Support <support@yourdomain>" [--alias "Founder <founder@yourdomain>" ...] --owners you@gmail.com,you@proton.me [--inbox founder@yourdomain=you@work.example ...] > env`)
	}
	for _, v := range append(append([]string{*domain, *owners}, aliases...), inboxes...) {
		if strings.ContainsAny(v, "\r\n;") {
			return errors.New("values cannot contain line breaks or ';'")
		}
	}
	aliasLine := strings.Join(aliases, "; ")
	inboxLine := ""
	if len(inboxes) > 0 {
		inboxLine = "ALIASZERO_ALIAS_INBOXES=" + strings.Join(inboxes, ";") + "\n"
	}
	// Check the result the way the service will read it, so a typo shows
	// now and not on the first start.
	if _, err := config.Load(func(k string) string {
		switch k {
		case "ALIASZERO_SECRET":
			return strings.Repeat("0", 64)
		case "ALIASZERO_DOMAIN":
			return *domain
		case "ALIASZERO_ALIASES":
			return aliasLine
		case "ALIASZERO_OWNERS":
			return *owners
		case "ALIASZERO_ALIAS_INBOXES":
			return strings.Join(inboxes, ";")
		case "ALIASZERO_SMTP_HOST":
			return "smtp.resend.com"
		case "ALIASZERO_SMTP_PASSWORD":
			return "x"
		}
		return ""
	}); err != nil {
		return err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	fmt.Fprintf(out, `# AliasZero settings. Save as /etc/aliaszero/env, owner root:aliaszero, mode 0640.
# Give the same ALIASZERO_SECRET to the Email Worker:
#   npx wrangler secret put ALIASZERO_SECRET
ALIASZERO_SECRET=%s
ALIASZERO_DOMAIN=%s
# Every support address, separated by ';'. Add as many as you need.
ALIASZERO_ALIASES=%s
ALIASZERO_OWNERS=%s
%s# Outgoing mail. Three ways (the docs page "Sending mail" has all three):
#   1. SMTP relay, the default: an SMTP account such as Resend sends for you.
#      For Resend: smtp.resend.com, 465, the user name resend, and an API key.
#   2. Own server: AliasZero delivers each mail itself on port 25, signed with
#      its own DKIM key. Remove the four SMTP lines, make the key with
#        sudo aliaszero dkim-key /etc/aliaszero/dkim.pem
#      and set ALIASZERO_SEND=direct and ALIASZERO_DKIM_KEY=/etc/aliaszero/dkim.pem
#   3. Exit server: as 2, for a host that blocks port 25. Port 25 goes to a
#      small VPS over WireGuard, or through ALIASZERO_SOCKS5=10.8.0.1:1080
ALIASZERO_SMTP_HOST=smtp.resend.com
ALIASZERO_SMTP_PORT=465
ALIASZERO_SMTP_USERNAME=resend
ALIASZERO_SMTP_PASSWORD=
ALIASZERO_DB_PATH=/var/lib/aliaszero/aliaszero.db
# Everything else has a safe default. deploy/env.example lists them all.
# Then run: aliaszero doctor
`, hex.EncodeToString(b), *domain, aliasLine, *owners, inboxLine)
	return nil
}

// wkdLookup prints the key an address publishes through WKD, or why none
// was found. It reports false when no usable key was found.
func wkdLookup(addr string, out io.Writer, w *pgp.WKD) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	k, err := w.Lookup(ctx, addr)
	switch {
	case errors.Is(err, pgp.ErrNoKey):
		fmt.Fprintf(out, "%s publishes no usable version 4 key, replies to it go out plain\n", addr)
		return false
	case err != nil:
		fmt.Fprintf(out, "lookup for %s failed: %v. Replies to it go out plain\n", addr, err)
		return false
	}
	exp := "no end date"
	if e := k.Expires(time.Now()); !e.IsZero() {
		exp = "runs out " + e.Format("2006-01-02")
	}
	fmt.Fprintf(out, "%s publishes key %s (%s), replies to it are encrypted\n", addr, k.Fingerprint(), exp)
	return true
}

// relayKeyCheck reports the relay key's state without changing it.
func relayKeyCheck(cfg config.Config, st *store.Store, addrs []string, say func(level, msg string, a ...any)) {
	rk, found, err := pgp.ReadRelayKey(context.Background(), st, cfg.PGPRotate, nil)
	switch {
	case err != nil:
		say("FAIL", "relay key: %v", err)
		return
	case !found:
		say("ok", "no relay key yet, the service makes one on first start")
		return
	}
	var live int
	var newest time.Time
	for _, s := range rk.Subkeys() {
		if !s.Expired {
			live++
		}
		if s.Expires.After(newest) {
			newest = s.Expires
		}
	}
	if live == 0 {
		say("WARN", "relay key %s has no working encryption subkey, start the service to make one", rk.Fingerprint())
		return
	}
	say("ok", "relay key %s, %d working subkey(s), newest runs to %s, published for %s. Check the Web Key Directory with: gpg --auto-key-locate clear,wkd --locate-external-keys ADDRESS",
		rk.Fingerprint(), live, newest.Format("2006-01-02"), strings.Join(addrs, ", "))
}

// relayKey prints the relay's public key for one of its addresses, in
// ASCII armor, for a mail app that can't look keys up.
func relayKey(args []string, out io.Writer, log *slog.Logger) error {
	env, rest, err := flags("relay-key", args)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(env)
	if err != nil {
		return err
	}
	if !cfg.PGP || !cfg.PGPRelayKey {
		return errors.New("the relay key is off, set ALIASZERO_PGP=on and ALIASZERO_PGP_RELAY_KEY=on")
	}
	addr := cfg.Aliases[0].Address
	if len(rest) == 1 {
		addr = strings.ToLower(rest[0])
	} else if len(rest) > 1 {
		return errors.New("usage: aliaszero relay-key [ADDRESS]")
	}
	st, err := openStore(cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()
	d, err := readDirectory(context.Background(), cfg, st)
	if err != nil {
		return err
	}
	local, _, _ := strings.Cut(addr, "@")
	ok := d.onOurDomain(addr) && relay.IsReplyLocal(cfg.ReplyPrefix, local) || slices.Contains(d.supportAddressList(cfg), addr)
	if !ok {
		return fmt.Errorf("%s is not a support address or a reply address on %s", addr, strings.Join(d.domains, " or "))
	}
	rk, found, err := pgp.ReadRelayKey(context.Background(), st, cfg.PGPRotate, nil)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("no relay key yet, the service makes one on first start")
	}
	a, err := rk.Armored(addr)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "# %s, fingerprint %s\n%s", addr, rk.Fingerprint(), a)
	return nil
}
