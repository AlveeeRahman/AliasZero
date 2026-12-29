// Command aliaszero runs the reply-as-support relay.
//
//	aliaszero serve             run the HTTP inbound endpoint
//	aliaszero check             load the config and print what it would do
//	aliaszero doctor [--json]   check settings, key, database and DNS records
//	aliaszero init              print a starting settings file
//	aliaszero threads           list conversations
//	aliaszero revoke ID         close a conversation
//	aliaszero reopen ID         open it again
//	aliaszero revoke-customer ADDRESS
//	aliaszero suppressed        list customer addresses that stopped taking mail
//	aliaszero unsuppress ADDRESS allow mail to one of them again
//	aliaszero held              list mail held because DMARC failed
//	aliaszero release ID        forward a held mail
//	aliaszero drop ID           delete a held mail
//	aliaszero failures          list the last sends the mail provider did not take
//	aliaszero queue [retry ID | drop ID]   list outgoing mail waiting for another try, retry or remove one
//	aliaszero addresses         list the support addresses and whether they take mail
//	aliaszero pause ADDRESS     hold new mail to a support address
//	aliaszero disable ADDRESS   refuse new mail to a support address
//	aliaszero enable ADDRESS    forward mail to it again
//	aliaszero block SENDER      drop mail from an address or @domain
//	aliaszero unblock SENDER    lift a block
//	aliaszero blocks            list blocked senders
//	aliaszero wkd ADDRESS       look up a customer's published PGP key
//	aliaszero relay-key [ADDRESS] print the relay's public key for an address
//	aliaszero key ...            move, rotate and recover the database key
//	aliaszero backup            write one sealed, signed backup now
//	aliaszero restore ...       open a backup with the offline recovery key
//	aliaszero release-key-new, release-sign, verify-release
//	aliaszero line ...          Line keys and status (QUIC between AliasZero instances)
//	aliaszero mailhost ...      optional mail hosting with Stalwart: customers and their panel links
//	aliaszero version
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/directsend"
	"github.com/AlveeeRahman/AliasZero/internal/keystore"
	"github.com/AlveeeRahman/AliasZero/internal/outqueue"
	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/AlveeeRahman/AliasZero/internal/pipe"
	"github.com/AlveeeRahman/AliasZero/internal/provider"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/safenet"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/server"
	"github.com/AlveeeRahman/AliasZero/internal/shield/box"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/spam"
	"github.com/AlveeeRahman/AliasZero/internal/store"
	"github.com/AlveeeRahman/AliasZero/internal/tlsrpt"
	"github.com/AlveeeRahman/AliasZero/internal/webhook"
	"golang.org/x/net/proxy"
)

var version = "dev"

const usage = `usage: aliaszero COMMAND

  init --domain D --alias A --owners O   print a starting settings file
  doctor [--json]                        check settings, key, database and DNS,
                                         --json prints JSON Lines
  line keygen FILE | pin FILE | status   Line keys and fallback counts
  pipe setup | rotate | check DOMAIN     internal encryption between AliasZero
                                         servers: make keys, print the records,
                                         test a domain
  mta-sts [--mode testing|enforce]       print the MTA-STS and TLS reporting
                                         records and policy for your domain
  dmarc FILE-OR-FOLDER ...               explain the DMARC reports in these files
                                         and say when a stricter rule is safe
  dkim-key FILE                          make the DKIM key for direct delivery
                                         and print its DNS record
  check                                  show what the settings will do
  threads                                list conversations
  revoke ID                              close a conversation
  reopen ID                              open a closed conversation again
  revoke-customer ADDRESS                close every conversation with one customer
  suppressed                             list customer addresses that bounced or
                                         complained, which get no more replies
  unsuppress ADDRESS                     allow replies to one of them again
  held                                   list mail held because the sender's
                                         domain failed DMARC
  release ID                             forward a held mail (the service sends
                                         it within a minute)
  drop ID                                delete a held mail
  failures                               list the last sends the receiving
                                         server did not take
  queue                                  list outgoing mail waiting for another
                                         try (owners' mail is kept until it
                                         goes out)
  queue retry ID                         try a queued or stopped mail again now
  queue drop ID                          remove a queued mail, it is not sent
  domains [add|remove DOMAIN]            list, add or remove your mail domains
                                         without a restart
  addresses                              list the support addresses and whether
                                         each one is on, paused or disabled
  addresses add "Name <ADDRESS>" [--owners a@x,b@y] | remove ADDRESS
                                         add or remove a support address
                                         without a restart
  pause ADDRESS                          hold new mail to a support address for
                                         you to release or drop
  disable ADDRESS                        refuse new mail to a support address,
                                         the sender gets a bounce
  enable ADDRESS                         forward mail to the address again
  block SENDER                           drop mail from an address, or from a
                                         whole domain written as @domain
  unblock SENDER                         lift a block
  blocks                                 list blocked senders
  wkd ADDRESS                            look up the PGP key an address publishes
  relay-key [ADDRESS]                    print the relay key for an address (2.0
                                         dropped the relay key, off by default)
  key COMMAND                            move, rotate and recover the database key
                                         (aliaszero key for the list)
  safe list | open | resend | repost | drop | secret
                                         sealed copies of mail that could not
                                         be delivered (ALIASZERO_SAFE_COPY)
  backup                                 write one sealed, signed backup now
  restore --recovery-key F --signer F BACKUP FOLDER
                                         open a backup with your offline key
  release-key-new --out FILE             make a release signing key (ML-DSA-87)
  release-sign --key FILE SHA256SUMS     sign a release
  verify-release --pub FILE SHA256SUMS   check a release signature
  mailhost customer NAME | customers | ping
                                         optional mail hosting with Stalwart:
                                         make a customer's panel link, list
                                         customers, check Stalwart answers
  serve                                  run the relay
  version                                print the version
  help                                   print this list

Commands that read settings take --env FILE (default /etc/aliaszero/env).
Run them with sudo: they read the database key as root, then run as the
database's owner, for example: sudo aliaszero doctor
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "init":
		if err := initEnv(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	case "doctor":
		if doctor(os.Args[2:], os.Stdout, log, netLookup{net.DefaultResolver}) {
			os.Exit(1)
		}
	case "dkim-key":
		if err := dkimKeyCmd(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	case "mta-sts":
		if err := mtaSTS(os.Args[2:], os.Stdout, netLookup{net.DefaultResolver}, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	case "dmarc":
		if err := dmarcCmd(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "threads", "revoke", "reopen", "revoke-customer", "suppressed", "unsuppress", "held", "release", "drop", "failures", "queue",
		"addresses", "domains", "pause", "disable", "enable", "block", "unblock", "blocks":
		if err := manage(os.Args[1], os.Args[2:], os.Stdout, log); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "check":
		env, _, err := flags("check", os.Args[2:])
		if err != nil {
			os.Exit(2)
		}
		cfg, err := loadConfig(env)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, a := range cfg.Aliases {
			to, owners := cfg.ForwardTo, cfg.Owners
			for _, in := range cfg.Inboxes {
				if strings.EqualFold(in.Alias, a.Address) {
					to, owners = in.Owners[0], in.Owners
				}
			}
			fmt.Printf("alias %s: customer mail is forwarded to %s, replies come back to %s<token>@%s, answered by %v\n", a, to, cfg.ReplyPrefix, addrDomain(a.Address), owners)
		}
		fmt.Println("domains and support addresses added with aliaszero domains add and aliaszero addresses add are in the database: list them with aliaszero domains and aliaszero addresses")
		fmt.Printf("DKIM check of owner replies: %v\n", cfg.RequireDKIM)
		if cfg.Send == "auto" && cfg.CanDirect() && cfg.CanRelay() {
			fmt.Printf("outgoing mail: ALIASZERO_SEND=auto picks at each start. When port 25 answers, AliasZero delivers mail itself. When it does not, the SMTP relay %s:%s sends\n", cfg.SMTPHost, cfg.SMTPPort)
		}
		if cfg.CanDirect() {
			fmt.Printf("outgoing mail: delivered directly to each recipient's mail servers on port 25, DKIM selector %s, TLS %s, EHLO name %s (ALIASZERO_SEND=%s)\n", cfg.DKIMSelector, cfg.DirectTLS, cfg.EHLOName, cfg.Send)
			if cfg.DKIMKeyNext != "" {
				fmt.Printf("DKIM rotation: every mail is also signed with %s under selector %s\n", cfg.DKIMKeyNext, cfg.DKIMSelectorNext)
			}
			if cfg.SOCKS5 != "" {
				host, _, _ := config.SOCKS5Parts(cfg.SOCKS5)
				fmt.Printf("port 25 goes through the SOCKS5 proxy at %s\n", host)
			}
		}
		if cfg.CanRelay() {
			fmt.Printf("outgoing mail: through the SMTP relay %s:%s (ALIASZERO_SEND=%s)\n", cfg.SMTPHost, cfg.SMTPPort, cfg.Send)
		}
		fmt.Printf("conversations kept %v after the last message\n", cfg.Keep)
		for _, k := range cfg.Retired {
			fmt.Printf("%s is set but no longer used (it was for an earlier 2.0 build), you can remove it\n", k)
		}
		fmt.Printf("private address in replies: %s, at most %d new messages per customer and %d per sender domain (%d when DMARC failed) per hour, %d sends per day in all, forwards and replies together (0 means no cap)\n", cfg.LeakPolicy, cfg.RatePerHour, cfg.DomainRatePerHour, cfg.DMARCFailRatePerHour, cfg.DailySendLimit)
		switch {
		case cfg.DataKey != "":
			fmt.Println("database key: from ALIASZERO_DATA_KEY")
		case cfg.DataKeyFile != "":
			fmt.Printf("database key: %s (ALIASZERO_DATA_KEY_FILE)\n", cfg.DataKeyFile)
		default:
			fmt.Printf("database key: the encrypted system credential %s, or %s, or the 1.x place next to the database (sudo aliaszero doctor shows which)\n", keystore.CredFile, keystore.DefaultFile)
		}
		if cfg.RecoveryPublicKey != "" {
			every := "off"
			if cfg.BackupEvery > 0 {
				every = "every " + cfg.BackupEvery.String()
			}
			fmt.Printf("recovery key: %s. Recovery copy of the key kept, backups %s into %s, newest %d kept\n", cfg.RecoveryPublicKey, every, cfg.BackupDir, cfg.BackupKeep)
		} else {
			fmt.Println("recovery key: not set, so no recovery copy and no backups (see docs/RECOVERY.md)")
		}
		fmt.Println(safeSummary(cfg))
		fmt.Println(pgpSummary(cfg))
		if cfg.EncryptedReplies == "pass" {
			fmt.Println("encrypted replies the relay can't open: sent on unchanged (ALIASZERO_ENCRYPTED_REPLIES=pass)")
		} else {
			fmt.Println("encrypted replies the relay can't open: refused, the owner gets a bounce (ALIASZERO_ENCRYPTED_REPLIES=refuse)")
		}
		if cfg.AllowUnsignedTo {
			fmt.Println("WARNING: ALIASZERO_ALLOW_UNSIGNED_TO is on, anyone holding a recent signed mail of yours could send it to a customer as support")
		}
		if cfg.AllowOutlook {
			fmt.Println("Outlook replies: accepted when Microsoft signed them (ALIASZERO_ALLOW_OUTLOOK=0 turns this off)")
		}
		if cfg.AllowOutlook || cfg.AllowUnsignedTo {
			if cfg.OutlookStart == "refuse" {
				fmt.Println("Outlook start mail: refused (ALIASZERO_OUTLOOK_START=refuse)")
			} else {
				fmt.Printf("Outlook start mail: held until you answer a note, at most %d notes a day (ALIASZERO_OUTLOOK_START, ALIASZERO_CONFIRM_DAILY_LIMIT)\n", cfg.ConfirmDailyLimit)
			}
		}
		if cfg.SpamURL == "" {
			fmt.Println("spam scoring: off (ALIASZERO_SPAM_URL)")
		} else {
			fmt.Printf("spam scoring: rspamd, spam is %s (ALIASZERO_SPAM_ACTION)\n", map[string]string{"label": "labelled", "reject": "refused when rspamd says reject, labelled otherwise"}[cfg.SpamAction])
			if cfg.SpamSpamhaus {
				fmt.Println("Spamhaus lists: on, check that your use fits Spamhaus's terms (ALIASZERO_SPAM_SPAMHAUS)")
			} else {
				fmt.Println("Spamhaus lists: off (ALIASZERO_SPAM_SPAMHAUS)")
			}
		}
		fmt.Printf("mail shield: %s (ALIASZERO_SHIELD)\n", map[string]string{"off": "off", "watch": "watching, it changes nothing", "on": "on, you get clean copies and originals are kept for 30 days"}[cfg.Shield])
		if cfg.Shield != "off" {
			if b, err := shieldBox(); err != nil {
				fmt.Println("WARNING: the mail shield can't find its own program:", err)
			} else if shut, err := b.Test(context.Background()); err != nil {
				fmt.Println("WARNING: the mail shield does not work on this server, mail would pass unchecked:", err)
			} else if !shut {
				fmt.Println("mail shield test: a mail was cleaned in a process of its own. Files and network are not shut off for it here, which needs Linux 6.7 and, in the service, the unit file of this version")
			} else {
				fmt.Println("mail shield test: a mail was cleaned in a process of its own, with files and network shut off")
			}
		}
		if cfg.EventsService != "" {
			fmt.Printf("provider delivery events: POST /events/%s with Basic auth (ALIASZERO_EVENTS_SERVICE)\n", cfg.EventsService)
		}
		if cfg.MetricsToken == "" {
			fmt.Println("metrics: off (ALIASZERO_METRICS_TOKEN)")
		} else {
			fmt.Println("metrics: GET /metrics with the bearer token (ALIASZERO_METRICS_TOKEN)")
		}
		if cfg.ReplyCc {
			fmt.Println("people on the customer's To and Cc: kept with the conversation and sent your replies (ALIASZERO_REPLY_CC)")
		} else {
			fmt.Println("people on the customer's To and Cc: your replies go to the customer only (ALIASZERO_REPLY_CC)")
		}
		fmt.Printf("mail that fails DMARC: %s (ALIASZERO_DMARC_ACTION)\n", map[string]string{"label": "forwarded with Unverified in the sender's name", "hold": "held for you to release or drop, with a note", "reject": "refused"}[cfg.DMARCAction])
		if !cfg.RequireDKIM {
			fmt.Println("WARNING: ALIASZERO_REQUIRE_DKIM is off, anyone who can forge your From address could reply as support")
		}
		if getenv, err := envGetter(env); err == nil {
			fmt.Println(mailhostSummary(getenv, cfg.DBPath))
		}
	case "wkd":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: aliaszero wkd ADDRESS")
			os.Exit(2)
		}
		if !wkdLookup(os.Args[2], os.Stdout, pgp.NewWKD()) {
			os.Exit(1)
		}
	case "relay-key":
		if err := relayKey(os.Args[2:], os.Stdout, log); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "key":
		if err := keyCmd(os.Args[2:], os.Stdout, log); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "safe":
		if err := safeCmd(os.Args[2:], os.Stdout, log); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "backup":
		if err := backupNow(os.Args[2:], os.Stdout, log); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "restore":
		if err := restoreCmd(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "release-key-new", "release-sign", "verify-release":
		run := map[string]func([]string, io.Writer) error{"release-key-new": releaseKeyNew, "release-sign": releaseSign, "verify-release": verifyRelease}[os.Args[1]]
		if err := run(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "pipe":
		if err := pipeCmd(os.Args[2:], os.Stdout, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "line":
		if err := lineCmd(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "mailhost":
		if err := mailhostCmd(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case box.Command: // started by serve for each mail, see internal/shield/box
		os.Exit(box.Main(os.Stdin, os.Stdout))
	case "serve":
		if err := serve(log); err != nil {
			log.Error("aliaszero stopped", "err", err)
			os.Exit(1)
		}
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

// ownerKeyFiles lists each mailbox that gets forwards and has a key, with
// its key file: ALIASZERO_FORWARD_TO's from ALIASZERO_PGP_OWNER_KEY, the rest
// from ALIASZERO_PGP_INBOX_KEYS.
func ownerKeyFiles(cfg config.Config) map[string]string {
	files := map[string]string{}
	if cfg.PGPOwnerKey != "" && cfg.ForwardTo != "" {
		files[cfg.ForwardTo] = cfg.PGPOwnerKey
	}
	for box, file := range cfg.PGPInboxKeys {
		files[box] = file
	}
	return files
}

// pgpPolicy builds the encryption the settings ask for, or nil when it is
// off. An owner key that can't be used stops the start, so a setup mistake
// shows up at once rather than as plain forwards. The relay key is returned
// too, for the Web Key Directory and the rotation timer.
func pgpPolicy(ctx context.Context, cfg config.Config, st *store.Store) (relay.Encryption, *pgp.RelayKey, error) {
	if !cfg.PGP {
		return nil, nil, nil
	}
	p := &pgp.Policy{Keys: st, RefusePlain: cfg.PGPReplyFallback == "refuse"}
	// Each key belongs to one mailbox, so a forward is only encrypted to the
	// key of the mailbox it goes to.
	p.OwnerKeys = map[string]*pgp.Key{}
	for box, file := range ownerKeyFiles(cfg) {
		k, err := pgp.LoadKeyFile(file, time.Now())
		if err != nil {
			return nil, nil, fmt.Errorf("owner key for %s, %s: %w", box, file, err)
		}
		p.OwnerKeys[box] = k
	}
	if cfg.PGPWKD {
		p.WKD = pgp.NewWKD()
	}
	if cfg.PGPRelayKey {
		rk, err := pgp.OpenRelayKey(ctx, st, "aliaszero@"+cfg.Domain, cfg.PGPRotate, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("relay key: %w", err)
		}
		p.Relay = rk
	}
	return p, p.Relay, nil
}

// wkdFor serves the relay key for the support addresses and the reply
// addresses, including the ones added in the database while it runs.
func wkdFor(cfg config.Config, rk *pgp.RelayKey, rl *relay.Relay) *server.WKD {
	if rk == nil {
		return nil
	}
	current := func() ([]string, map[string]string, map[string]bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		aliases := map[string]bool{}
		fixed := map[string]string{}
		for _, a := range rl.SupportAddresses(ctx) {
			addr := strings.ToLower(a.Address)
			aliases[addr] = true
			l := strings.SplitN(addr, "@", 2)[0]
			fixed[pgp.Hash(l)] = l
		}
		return rl.Domains(ctx), fixed, aliases
	}
	domains, fixed, _ := current()
	return &server.WKD{Keys: rk, Domains: domains, Fixed: fixed,
		Current: func() ([]string, map[string]string) {
			d, f, _ := current()
			return d, f
		},
		Serve: func(l, d string) bool {
			_, _, aliases := current()
			return aliases[l+"@"+d] || relay.IsReplyLocal(cfg.ReplyPrefix, l)
		}}
}

func pgpSummary(cfg config.Config) string {
	if !cfg.PGP {
		return "PGP: off"
	}
	s := "PGP: on"
	files := ownerKeyFiles(cfg)
	boxes := make([]string, 0, len(files))
	for box := range files {
		boxes = append(boxes, box)
	}
	slices.Sort(boxes)
	for _, box := range boxes {
		s += ", forwards to " + box + " encrypted to the key in " + files[box]
	}
	if cfg.PGPWKD {
		s += ", replies encrypted when the customer publishes a key (WKD), plain otherwise"
	}
	if cfg.PGPRelayKey {
		s += fmt.Sprintf(", relay key on (subkeys used %d days, then deleted %d days after), reply fallback %s",
			int(cfg.PGPRotate.Hours()/24), int(cfg.PGPRotate.Hours()/24), cfg.PGPReplyFallback)
	}
	return s
}

func serve(log *slog.Logger) error {
	cfg, err := config.Load(nil)
	if err != nil {
		return err
	}
	if err := cfg.CheckDirectSource(); err != nil {
		return err
	}
	creds, _ := keystore.DetectSystemd()
	found, created, err := keystore.LoadForServe(keystore.Standard(cfg.DBPath, cfg.DataKey, cfg.DataKeyFile, creds))
	if err != nil {
		return err
	}
	switch {
	case created:
		log.Warn("made a new database key. Make an offline recovery key and set ALIASZERO_RECOVERY_PUBLIC_KEY, see docs/RECOVERY.md", "file", found.Path)
	case found.Kind == keystore.KindLegacy:
		log.Warn("the database key is still next to the database, where 1.x kept it. Move it: sudo aliaszero key migrate", "file", found.Path)
	case found.Kind == keystore.KindEnv:
		log.Warn("the database key is in the settings (ALIASZERO_DATA_KEY). Move it: sudo aliaszero key migrate")
	}
	sl, err := seal.NewRing(found.Ring)
	if err != nil {
		return err
	}
	if os.MkdirAll(filepath.Dir(cfg.DBPath), 0o750) == nil {
		release, err := keystore.Lock(cfg.DBPath)
		if err != nil {
			return err
		}
		defer release()
	}
	st, err := store.Open(cfg.DBPath, sl)
	if err != nil {
		return err
	}
	defer st.Close()
	if n, err := st.Stale(context.Background()); err == nil && n > 0 && len(found.Ring.Keys) > 0 {
		log.Warn("some values are sealed with an older data key, run key rotate again to finish", "count", n)
	}
	log.Info("database key", "place", string(found.Kind), "key_ids", strings.Join(found.Ring.IDs(), " "))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := keepSafe(ctx, cfg, st, found, log); err != nil {
		return err
	}
	safe, err := safeKeeper(cfg, st, found, log)
	if err != nil {
		// Safe copy is extra: without it mail still flows as before.
		log.Error("safe copy is set but can't run, so no copies are kept", "err", err)
		safe = nil
	}

	enc, rk, err := pgpPolicy(ctx, cfg, st)
	if err != nil {
		return err
	}
	cfg = autoLine(cfg, log)
	pr, err := pipeStart(cfg, log)
	if err != nil {
		if !cfg.LineAuto {
			return err
		}
		log.Warn("line: automatic Line and owner pipe turned off, mail takes the normal path", "err", err)
		cfg = lineOff(cfg)
		pr = nil
	}
	var smtp relay.Sender
	mode, why := pickSend(cfg, netLookup{net.DefaultResolver})
	log.Info("outgoing mail", "mode", mode, "why", why)
	if mode == "relay" {
		// As in 1.x: a failed hand-off goes back to the inbound side, which
		// tries again, so the relay account's own queue does the waiting.
		smtp = smtpRelay(cfg, log)
	} else {
		direct, err := outSender(cfg, log)
		if err != nil {
			return err
		}
		if ds, ok := direct.(*directsend.Sender); ok {
			ds.Policies = st
			if cfg.TLSRPT {
				rep := tlsReporter(cfg, st, ds, log)
				ds.Report = rep.Record
				go runTLSReports(ctx, rep, log)
				log.Info("TLS reports on: one a day to each domain that asks for them")
			}
		}
		oq := &outqueue.Queue{
			Next: direct, Store: st, Keep: ownerMailbox(cfg), Late: lateNotice(cfg, direct, log),
			First: cfg.QueueFirstRetry, Max: cfg.QueueMaxRetryGap, GiveUp: cfg.QueueGiveUp,
			Log: func(msg string, args ...any) { log.Warn(msg, args...) },
		}
		if safe != nil {
			oq.GaveUp = safeGaveUp(safe, st, log)
		}
		go oq.Run(ctx)
		smtp = oq
	}
	var copier relay.SafeCopier
	if safe != nil {
		copier = safe
	}
	wm, err := wireMail(cfg, st, enc, pr, smtp, copier, log)
	if err != nil {
		return err
	}
	inbound, rl, lr := wm.inbound, wm.relay, wm.line
	if pr != nil {
		// A kept policy whose key changes without DANE is told to the owner.
		// Set before any mail or Line traffic uses the resolver.
		pr.res.Notify = rl.NoteOwner
	}
	if safe != nil {
		// The keeper tells the owner through the relay, so it starts once
		// the relay is there.
		safe.Notify = rl.NoteOwner
		go safe.Run(ctx)
		log.Info("safe copy on", "mode", cfg.SafeCopy, "dir", cfg.SafeDir, "days", cfg.SafeDays)
	}
	pr.maintain(ctx, cfg, log)
	lineErr := lr.start(ctx, cfg, inbound, pr.lineAccept(), log)

	hs := &server.Server{
		Secret: []byte(cfg.Secret), Relay: inbound, PipePolicies: pr.policies(cfg), Log: log, WKD: wkdFor(cfg, rk, rl),
		MetricsToken: cfg.MetricsToken, Metrics: rl, TrustedProxies: cfg.TrustedProxies,
	}
	if cfg.EventsService != "" {
		// Provider delivery events (bounces, complaints) at POST /events/{service}.
		// Mailgun's one-time tokens go in the database's seen table, so a
		// restart lets no captured request be replayed.
		if hs.Webhook, err = webhook.New(cfg.EventsService, cfg.EventsPassword, cfg.EventsSigningKey, st); err != nil {
			return fmt.Errorf("provider events (ALIASZERO_EVENTS_SERVICE): %w", err)
		}
		hs.Events = rl
		log.Info("provider delivery events on", "path", "/events/"+cfg.EventsService)
	}
	srv := server.NewHTTPServer(cfg.Listen, hs.Routes(), log)
	if rk != nil {
		go func() {
			t := time.NewTicker(time.Hour)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				if changed, err := rk.Rotate(ctx); err != nil {
					log.Error("relay key rotation", "err", err)
				} else if changed {
					log.Info("relay key rotated", "fingerprint", rk.Fingerprint())
				}
			}
		}()
	}

	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			if n, err := st.Prune(ctx, cfg.Keep); err != nil {
				log.Error("prune", "err", err)
			} else if n > 0 {
				log.Info("pruned idle conversations", "count", n)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	// Held mail the owner released with aliaszero release is forwarded by
	// this process, which holds the settings and the sending setup.
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if n, err := rl.ForwardReleased(ctx); err != nil {
				log.Error("released mail", "err", err)
			} else if n > 0 {
				log.Info("released mail handled", "count", n)
			}
		}
	}()

	// Documents the shield could not rebuild come back from the scan room as
	// pictures, in a mail of their own.
	if cfg.ScanRoomCmd != "" {
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				if n, err := rl.VisitScanRoom(ctx); err != nil {
					log.Error("scan room", "err", err)
				} else if n > 0 {
					log.Info("safe copies sent", "mails", n)
				}
			}
		}()
	}

	// The listener caps how many connections are open at once, see
	// server.Listen.
	ln, err := server.Listen(cfg.Listen, cfg.TrustedProxies)
	if err != nil {
		return err
	}
	stopMailhost := startMailhost(ctx, os.Getenv, cfg.DBPath, log)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	log.Info("aliaszero listening", "addr", cfg.Listen, "version", version)
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case err := <-lineErr:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	stopMailhost(shut)
	err = srv.Shutdown(shut)
	// Notes about addresses that delivery events stopped may still be on
	// their way. They need the database, which closes when serve returns.
	rl.WaitNotes(shut)
	if ctx.Err() != nil {
		// Line's last status file is written as ctx ends, before serve
		// returns.
		lr.wait(shut)
	}
	return err
}

func relayInboxes(in []config.Inbox) []relay.Inbox {
	out := make([]relay.Inbox, 0, len(in))
	for _, i := range in {
		out = append(out, relay.Inbox{Alias: i.Alias, Owners: i.Owners})
	}
	return out
}

// smtpRelay is the outgoing SMTP account (ALIASZERO_SEND=relay). Each
// connection's TLS version and key exchange go to the debug log, and a
// classical key exchange to the warning log once.
// cleaner returns the mail shield's box, which runs this same program again
// for each mail. A box that does not work here is said at the start, and mail
// still arrives.
func cleaner(cfg config.Config, log *slog.Logger) relay.Cleaner {
	if cfg.Shield == "off" || cfg.Shield == "" {
		return nil
	}
	b, err := shieldBox()
	shut := false
	if err == nil {
		shut, err = b.Test(context.Background())
	}
	if err != nil {
		log.Error("the mail shield does not work on this server, mail passes unchecked", "err", err)
	} else {
		log.Info("mail shield", "mode", cfg.Shield, "files_and_network_shut", shut)
	}
	return b.Clean
}

func shieldBox() (*box.Box, error) {
	// /proc/self/exe stays this very program while an update replaces the
	// file it came from.
	exe := "/proc/self/exe"
	if _, err := os.Stat(exe); err != nil {
		if exe, err = os.Executable(); err != nil {
			return box.New(exe), err
		}
	}
	return box.New(exe, box.Command), nil
}

// wireMail builds the mail path that serve runs around base, the sender that
// hands mail to the SMTP relay or delivers it directly. Outgoing mail to a
// domain whose sealing key is trusted through DNS (internal encryption, part
// A) is sealed first (part B). It then tries Line when Line is on and the
// domain is a peer, and otherwise goes out through base. Incoming mail is opened when sealed, then goes to the relay.
// ownerDKIMLookup is nil in production, where owner signatures are checked
// against DNS. The end-to-end test points it at the test key's record.
var ownerDKIMLookup relay.LookupTXT

func wireMail(cfg config.Config, st *store.Store, enc relay.Encryption, pr *pipeRun, base relay.Sender, safe relay.SafeCopier, log *slog.Logger) (*mailWiring, error) {
	// The Sealer sits outside Line, so mail to a peer with a trusted sealing
	// key is sealed (part B) both over Line and on every fallback.
	sender, lr, err := lineSender(cfg, base, pr, log)
	if err != nil {
		return nil, err
	}
	if pr != nil {
		sender = &pipe.Sealer{Next: sender, Resolver: pr.res, Signer: pr.id.Key, Log: log, Stats: pr.stats}
	}
	rl := relay.New(relay.Config{
		Domain: cfg.Domain, MoreDomains: cfg.MoreDomains, Aliases: cfg.Aliases, Owners: cfg.Owners, OwnerNames: cfg.OwnerNames, ForwardTo: cfg.ForwardTo,
		Inboxes:     relayInboxes(cfg.Inboxes),
		ReplyPrefix: cfg.ReplyPrefix, RequireDKIM: cfg.RequireDKIM, AllowUnsignedTo: cfg.AllowUnsignedTo,
		RefuseOutlook: !cfg.AllowOutlook, OutlookStart: cfg.OutlookStart, ConfirmDailyLimit: cfg.ConfirmDailyLimit,
		LeakPolicy: relay.LeakPolicy(cfg.LeakPolicy), RatePerHour: cfg.RatePerHour, DailySendLimit: cfg.DailySendLimit,
		DomainRatePerHour: cfg.DomainRatePerHour, DMARCFailRatePerHour: cfg.DMARCFailRatePerHour,
		PlainSender: !cfg.SenderNotice, PGP: enc, EncryptedReplies: cfg.EncryptedReplies,
		Spam: spamChecker(cfg), SpamPolicy: relay.SpamPolicy(cfg.SpamAction), SpamSenderIP: cfg.SpamSenderIP, DMARCPolicy: relay.DMARCPolicy(cfg.DMARCAction),
		Shield: relay.ShieldMode(cfg.Shield), ShieldKeepImages: cfg.ShieldKeepImages, Clean: cleaner(cfg, log), ScanRoom: cfg.ScanRoomCmd,
		ReplyCc: cfg.ReplyCc, LookupTXT: ownerDKIMLookup, BounceAddress: delivers(base),
		ServiceBounces: serviceBounces(cfg, base),
		// A delivery event's note to the owner goes out after the event is
		// recorded, so the provider's webhook request is answered at once.
		BackgroundNotes: true,
		// Direct delivery DKIM-signs and seals the edge's result into ARC.
		SealResults: delivers(base),
		Safe:        safe,
	}, st, sender, log)
	var inbound pipe.Handler = rl
	if pr != nil {
		inbound = &pipe.Opener{Next: rl, Keys: pr.keys, Resolver: pr.res, Domain: cfg.Domain, Log: log, Stats: pr.stats, Replay: st}
	}
	return &mailWiring{inbound: inbound, relay: rl, line: lr, out: sender}, nil
}

// delivers reports whether base is the relay's own delivery queue, which
// keeps the envelope sender it is given.
func delivers(base relay.Sender) bool {
	_, ok := base.(*outqueue.Queue)
	return ok
}

// serviceBounces reports whether base is a relay service that mails reports
// back, which internal/provider marks: Amazon SES. SES replaces
// the Message-ID and mails bounces to the envelope sender it was given
// (docs.aws.amazon.com/ses/latest/dg: header-fields,
// monitor-sending-activity-using-notifications-email).
func serviceBounces(cfg config.Config, base relay.Sender) bool {
	prov, _ := provider.For(cfg.SMTPHost)
	return !delivers(base) && prov.ServiceBounces
}

// mailWiring is what wireMail builds. out is the outgoing sender the relay
// uses: Line around the sealed envelope around base, as far as each is on.
type mailWiring struct {
	inbound pipe.Handler
	relay   *relay.Relay
	line    *lineRun
	out     relay.Sender
}

func smtpRelay(cfg config.Config, log *slog.Logger) smtpout.Relay {
	var warned atomic.Bool
	// internal/provider knows what each relay service reads and answers.
	// A host it doesn't know is sent to exactly as in 2.2.1.
	// The tag header that carries AliasZero's own id is for the service's
	// delivery events, so it goes on only when ALIASZERO_EVENTS_SERVICE
	// names that service. Postmark's X-PM-KeepID stays on either way: it
	// keeps the Message-ID AliasZero chose, which threading needs.
	prov, _ := provider.For(cfg.SMTPHost)
	prov = prov.WithEvents(cfg.EventsService)
	var headers func(string) string
	if prov.KeepID != "" || prov.Tag != nil {
		headers = prov.Headers
	}
	return smtpout.Relay{
		AccountFault: prov.AccountFault, TLSFromStart: prov.ImplicitTLS, Headers: headers,
		Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword,
		HelloName: cfg.Domain, RequirePQ: cfg.SMTPRequirePQ,
		OnTLS: func(i smtpout.TLSInfo) {
			log.Debug("smtp relay tls", "tls", i.String(), "post_quantum", i.PostQuantum())
			if !i.PostQuantum() && warned.CompareAndSwap(false, true) {
				log.Warn("the SMTP relay connection has no post-quantum key exchange", "tls", i.String())
			}
		},
	}
}

// outSender is direct delivery (ALIASZERO_SEND=direct) to each recipient's
// own mail servers, from this server or through ALIASZERO_SOCKS5.
func outSender(cfg config.Config, log *slog.Logger) (relay.Sender, error) {
	key, err := directsend.LoadKey(cfg.DKIMKey)
	if err != nil {
		return nil, fmt.Errorf("ALIASZERO_DKIM_KEY: %w", err)
	}
	dial, err := outDialer(cfg)
	if err != nil {
		return nil, fmt.Errorf("ALIASZERO_SOCKS5: %w", err)
	}
	var dane *directsend.DANE
	if cfg.DANEResolver != "" {
		dane = &directsend.DANE{Resolver: cfg.DANEResolver}
	}
	signer := &directsend.DKIM{Selector: cfg.DKIMSelector, Key: key}
	if cfg.DKIMKeyNext != "" {
		next, err := directsend.LoadKey(cfg.DKIMKeyNext)
		if err != nil {
			return nil, fmt.Errorf("ALIASZERO_DKIM_KEY_NEXT: %w", err)
		}
		signer.Next = &directsend.DKIM{Selector: cfg.DKIMSelectorNext, Key: next}
	}
	return &directsend.Sender{
		HelloName: cfg.EHLOName,
		Dial:      dial,
		IPFamily:  cfg.DirectIPFamily,
		SourceIP:  net.ParseIP(cfg.DirectSourceIP),
		DANE:      dane,
		DKIM:      signer,
		TLS:       cfg.DirectTLS,
		OnTLS: func(host string, i smtpout.TLSInfo) {
			log.Debug("direct delivery tls", "host", host, "tls", i.String(), "post_quantum", i.PostQuantum())
		},
		Log: func(msg string, args ...any) { log.Warn(msg, args...) },
	}, nil
}

// tlsReporter counts direct deliveries for SMTP TLS Reporting (RFC 8460)
// and sends the reports from tls-reports@ the relay's domain, signed with
// its DKIM key, through a sender that falls back to plain text, since a
// report must be delivered despite TLS failures (section 3).
func tlsReporter(cfg config.Config, st *store.Store, ds *directsend.Sender, log *slog.Logger) *tlsrpt.Reporter {
	from := "tls-reports@" + cfg.Domain
	contact := cfg.TLSRPTContact
	if contact == "" {
		contact = from
	}
	rs := ds.ForReports()
	return &tlsrpt.Reporter{
		Store: st, Org: cfg.Domain, Contact: contact, Submitter: cfg.Domain, From: from,
		LookupTXT: net.DefaultResolver.LookupTXT,
		Mail: func(ctx context.Context, from, to string, msg []byte) error {
			return rs.Send(ctx, from, to, msg)
		},
		Log: func(msg string, args ...any) { log.Info(msg, args...) },
	}
}

// runTLSReports sends the reports for finished days once an hour, so
// each goes out early on the next UTC day and failed ones are retried.
func runTLSReports(ctx context.Context, rep *tlsrpt.Reporter, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := rep.SendDue(ctx); err != nil {
			log.Warn("TLS reports", "err", redact.Err(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// spamChecker is rspamd when ALIASZERO_SPAM_URL is set, and nil otherwise.
// A nil interface, not a nil *spam.Rspamd, keeps the relay's check off.
func spamChecker(cfg config.Config) relay.SpamChecker {
	if cfg.SpamURL == "" {
		return nil
	}
	return &spam.Rspamd{URL: cfg.SpamURL, Spamhaus: cfg.SpamSpamhaus}
}

// addrDomain is the lower-case domain of an address.
func addrDomain(addr string) string {
	return strings.ToLower(addr[strings.LastIndexByte(addr, '@')+1:])
}

// outDialer is how outgoing port 25 connections are opened: directly (nil),
// directly from ALIASZERO_DIRECT_IP_FAMILY and ALIASZERO_DIRECT_SOURCE_IP,
// or through the SOCKS5 proxy in ALIASZERO_SOCKS5.
func outDialer(cfg config.Config) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	if cfg.SOCKS5 == "" {
		return familyDialer(cfg), nil
	}
	addr, user, err := config.SOCKS5Parts(cfg.SOCKS5)
	if err != nil {
		return nil, err
	}
	var auth *proxy.Auth
	if user != nil {
		pw, _ := user.Password()
		auth = &proxy.Auth{User: user.Username(), Password: pw}
	}
	d, err := proxy.SOCKS5("tcp", addr, auth, &net.Dialer{Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("the SOCKS5 dialer can't take a context")
	}
	return publicThrough(cd.DialContext, net.DefaultResolver.LookupNetIP), nil
}

// publicThrough resolves the mail server's name here and hands the proxy
// only public addresses. A proxy that resolved the name itself would reach
// the exit server's own loopback or LAN wherever an MX record points there.
func publicThrough(dial func(ctx context.Context, network, addr string) (net.Conn, error),
	lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		family := "ip"
		switch network {
		case "tcp4":
			family = "ip4"
		case "tcp6":
			family = "ip6"
		}
		ips, err := lookup(ctx, family, host)
		if err != nil {
			return nil, err
		}
		last := fmt.Errorf("no address for %s", host)
		for _, ip := range ips {
			if !safenet.Public(ip) {
				last = fmt.Errorf("%w: %s", safenet.ErrNotPublic, ip.Unmap())
				continue
			}
			c, err := dial(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
}

// inboxOwner is the mailbox that mail to the support address alias reaches,
// other than skip where its inbox has another owner.
func inboxOwner(cfg config.Config, alias, skip string) string {
	owners := append([]string{cfg.ForwardTo}, cfg.Owners...)
	for _, in := range cfg.Inboxes {
		if strings.EqualFold(in.Alias, alias) && len(in.Owners) > 0 {
			owners = in.Owners
		}
	}
	first := ""
	for _, o := range owners {
		if o == "" {
			continue
		}
		if first == "" {
			first = o
		}
		if !strings.EqualFold(o, skip) {
			return o
		}
	}
	return first
}

// familyDialer dials directly over cfg.DirectIPFamily from
// cfg.DirectSourceIP, or is nil when neither is set. doctor's port 25 test
// then goes the same way as direct delivery.
func familyDialer(cfg config.Config) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return familyDialerWith(cfg, safenet.PublicOnly)
}

// familyDialerWith is familyDialer with the address check as a parameter,
// so tests can reach a server on loopback.
func familyDialerWith(cfg config.Config, control func(network, address string, c syscall.RawConn) error) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if cfg.DirectIPFamily == "" && cfg.DirectSourceIP == "" {
		return nil
	}
	d := &net.Dialer{Timeout: 10 * time.Second, Control: control}
	if ip := net.ParseIP(cfg.DirectSourceIP); ip != nil {
		d.LocalAddr = &net.TCPAddr{IP: ip}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch cfg.DirectIPFamily {
		case "ipv4":
			network = "tcp4"
		case "ipv6":
			network = "tcp6"
		}
		return d.DialContext(ctx, network, addr)
	}
}

// ownerMailbox reports the owners' own mailboxes from the settings. The
// queue never gives up mail for them, so customer mail is not lost.
func ownerMailbox(cfg config.Config) func(string) bool {
	own := map[string]bool{}
	add := func(a string) {
		if a != "" {
			own[strings.ToLower(a)] = true
		}
	}
	add(cfg.ForwardTo)
	for _, o := range cfg.Owners {
		add(o)
	}
	for _, in := range cfg.Inboxes {
		for _, o := range in.Owners {
			add(o)
		}
	}
	return func(rcpt string) bool { return own[strings.ToLower(rcpt)] }
}

// lateNotice tells the sender that a queued mail is late, given up, or
// refused for good and kept. It is a delivery status notification (RFC
// 3464) sent with MAIL FROM:<> to the queued mail's reverse-path, once, and
// is only logged if that fails. RFC 5321 sections 4.5.5 and 6.1 name the
// reverse-path as the one place a notice goes. The relay only queues mail
// from its own addresses, so the notice comes back to it: at a reply's
// bounce address it reaches that conversation's owner, and a failure for
// good stops the customer address, as any late bounce does. A forward to
// an owner's own mailbox has a support address as its reverse-path, and
// mail there reaches that address's owners, so the notice goes straight to
// them: to another owner of the same inbox where there is one. A mail sent
// with the null reverse-path gets no notice, as RFC 5321 section 4.5.5 and
// RFC 3464 section 2 ask. Stalwart does the same (crates/smtp/src/queue/
// dsn.rs, send_dsn sends only when return_path is not empty, to it).
func lateNotice(cfg config.Config, send relay.Sender, log *slog.Logger) func(context.Context, store.Queued, outqueue.Notice, error) {
	own := ownerMailbox(cfg)
	return func(ctx context.Context, q store.Queued, n outqueue.Notice, err error) {
		to := strings.TrimSpace(q.From)
		if to == "" || to == "<>" {
			log.Warn("queued mail with the null sender is late, no notice sent", "id", q.ID, "notice", int(n))
			return
		}
		if own(q.Rcpt) {
			to = inboxOwner(cfg, q.From, q.Rcpt)
		}
		if to == "" {
			log.Error("queued mail late, no owner to tell", "id", q.ID, "notice", int(n))
			return
		}
		msg := outqueue.DSN(cfg.Domain, to, q, n, err, time.Now())
		if serr := send.Send(ctx, "", to, msg); serr != nil {
			log.Error("could not send the notice about a queued mail", "id", q.ID, "notice", int(n), "err", redact.Err(serr))
		}
	}
}
