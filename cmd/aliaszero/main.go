// Command aliaszero runs the reply-as-support relay.
//
//	aliaszero serve             run the HTTP inbound endpoint
//	aliaszero check             load the config and print what it would do
//	aliaszero doctor            check settings, key, database and DNS records
//	aliaszero init              print a starting settings file
//	aliaszero threads           list conversations
//	aliaszero revoke ID         close a conversation
//	aliaszero reopen ID         open it again
//	aliaszero revoke-customer ADDRESS
//	aliaszero wkd ADDRESS       look up a customer's published PGP key
//	aliaszero relay-key [ADDRESS] print the relay's public key for an address
//	aliaszero version
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/server"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

var version = "dev"

const usage = `usage: aliaszero COMMAND

  init --domain D --alias A --owners O   print a starting settings file
  doctor                                 check settings, key, database and DNS
  check                                  show what the settings will do
  threads                                list conversations
  revoke ID                              close a conversation
  reopen ID                              open a closed conversation again
  revoke-customer ADDRESS                close every conversation with one customer
  wkd ADDRESS                            look up the PGP key an address publishes
  relay-key [ADDRESS]                    print the relay's public key for an address
  serve                                  run the relay
  version

Commands that read settings take --env FILE (default /etc/aliaszero/env).
Run them as the service user: sudo -u aliaszero aliaszero doctor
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
	case "threads", "revoke", "reopen", "revoke-customer":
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
			fmt.Printf("alias %s: customer mail is forwarded to %s, replies come back to %s<token>@%s\n", a, cfg.ForwardTo, cfg.ReplyPrefix, cfg.Domain)
		}
		fmt.Printf("owners allowed to reply: %v (DKIM check %v)\n", cfg.Owners, cfg.RequireDKIM)
		fmt.Printf("outgoing SMTP: %s:%s, conversations kept %v after the last message\n", cfg.SMTPHost, cfg.SMTPPort, cfg.Keep)
		fmt.Printf("private address in replies: %s, at most %d new messages per customer per hour, %d forwards and %d replies per day (0 means no cap)\n", cfg.LeakPolicy, cfg.RatePerHour, cfg.DailySendLimit, cfg.DailySendLimit)
		if cfg.DataKey != "" {
			fmt.Println("database key: from ALIASZERO_DATA_KEY")
		} else {
			fmt.Printf("database key: %s (made on first start if missing, back it up)\n", cfg.DataKeyFile)
		}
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
		if !cfg.RequireDKIM {
			fmt.Println("WARNING: ALIASZERO_REQUIRE_DKIM is off, anyone who can forge your From address could reply as support")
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

// dataKey returns the database key from the environment, or from the key
// file, making the file on first start.
func dataKey(cfg config.Config, log *slog.Logger) ([]byte, error) {
	if cfg.DataKey != "" {
		return seal.ParseKey(cfg.DataKey)
	}
	key, created, err := seal.LoadOrCreateKeyFile(cfg.DataKeyFile)
	if err != nil {
		return nil, fmt.Errorf("database key %s: %w", cfg.DataKeyFile, err)
	}
	if created {
		log.Warn("made a new database key, back it up, without it the database cannot be read", "file", cfg.DataKeyFile)
	}
	return key, nil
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
	if cfg.PGPOwnerKey != "" {
		k, err := pgp.LoadKeyFile(cfg.PGPOwnerKey, time.Now())
		if err != nil {
			return nil, nil, fmt.Errorf("ALIASZERO_PGP_OWNER_KEY %s: %w", cfg.PGPOwnerKey, err)
		}
		p.OwnerKey = k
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

// wkdFor serves the relay key for the aliases and the reply addresses.
func wkdFor(cfg config.Config, rk *pgp.RelayKey) *server.WKD {
	if rk == nil {
		return nil
	}
	aliases := map[string]bool{}
	fixed := map[string]string{}
	for _, a := range cfg.Aliases {
		l := strings.ToLower(strings.SplitN(a.Address, "@", 2)[0])
		aliases[l] = true
		fixed[pgp.Hash(l)] = l
	}
	return &server.WKD{Keys: rk, Domain: cfg.Domain, Fixed: fixed, Serve: func(l string) bool {
		return aliases[l] || relay.IsReplyLocal(cfg.ReplyPrefix, l)
	}}
}

func pgpSummary(cfg config.Config) string {
	if !cfg.PGP {
		return "PGP: off"
	}
	s := "PGP: on"
	if cfg.PGPOwnerKey != "" {
		s += ", forwards encrypted to the key in " + cfg.PGPOwnerKey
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
	key, err := dataKey(cfg, log)
	if err != nil {
		return err
	}
	sl, err := seal.New(key)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath, sl)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	enc, rk, err := pgpPolicy(ctx, cfg, st)
	if err != nil {
		return err
	}
	rl := relay.New(relay.Config{
		Domain: cfg.Domain, Aliases: cfg.Aliases, Owners: cfg.Owners, OwnerNames: cfg.OwnerNames, ForwardTo: cfg.ForwardTo,
		ReplyPrefix: cfg.ReplyPrefix, RequireDKIM: cfg.RequireDKIM, AllowUnsignedTo: cfg.AllowUnsignedTo,
		RefuseOutlook: !cfg.AllowOutlook, OutlookStart: cfg.OutlookStart, ConfirmDailyLimit: cfg.ConfirmDailyLimit,
		LeakPolicy: relay.LeakPolicy(cfg.LeakPolicy), RatePerHour: cfg.RatePerHour, DailySendLimit: cfg.DailySendLimit,
		PlainSender: !cfg.SenderNotice, PGP: enc, EncryptedReplies: cfg.EncryptedReplies,
	}, st, smtpout.Relay{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, HelloName: cfg.Domain}, log)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           (&server.Server{Secret: []byte(cfg.Secret), Relay: rl, Log: log, WKD: wkdFor(cfg, rk)}).Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
	}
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

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("aliaszero listening", "addr", cfg.Listen, "version", version)
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(shut)
}
