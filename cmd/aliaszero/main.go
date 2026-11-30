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
	"syscall"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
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
		fmt.Printf("private address in replies: %s, at most %d new messages per customer per hour, %d sent per day (0 means no cap)\n", cfg.LeakPolicy, cfg.RatePerHour, cfg.DailySendLimit)
		if cfg.DataKey != "" {
			fmt.Println("database key: from ALIASZERO_DATA_KEY")
		} else {
			fmt.Printf("database key: %s (made on first start if missing, back it up)\n", cfg.DataKeyFile)
		}
		if !cfg.RequireDKIM {
			fmt.Println("WARNING: ALIASZERO_REQUIRE_DKIM is off, anyone who can forge your From address could reply as support")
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

	rl := relay.New(relay.Config{
		Domain: cfg.Domain, Aliases: cfg.Aliases, Owners: cfg.Owners, ForwardTo: cfg.ForwardTo,
		ReplyPrefix: cfg.ReplyPrefix, RequireDKIM: cfg.RequireDKIM,
		LeakPolicy: relay.LeakPolicy(cfg.LeakPolicy), RatePerHour: cfg.RatePerHour, DailySendLimit: cfg.DailySendLimit,
		PlainSender: !cfg.SenderNotice,
	}, st, smtpout.Relay{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword}, log)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           (&server.Server{Secret: []byte(cfg.Secret), Relay: rl, Log: log}).Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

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
