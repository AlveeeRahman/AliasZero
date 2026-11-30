// Command aliaszero runs the reply-as-support relay.
//
//	aliaszero serve     run the HTTP inbound endpoint
//	aliaszero check     load the config and print what it would do
//	aliaszero version
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/server"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: aliaszero serve | check | version")
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "check":
		cfg, err := config.Load(nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, a := range cfg.Aliases {
			fmt.Printf("alias %s: customer mail is forwarded to %s, replies come back to %s<token>@%s\n", a, cfg.ForwardTo, cfg.ReplyPrefix, cfg.Domain)
		}
		fmt.Printf("owners allowed to reply: %v (DKIM check %v)\n", cfg.Owners, cfg.RequireDKIM)
		fmt.Printf("outgoing SMTP: %s:%s, conversations kept %v after the last message\n", cfg.SMTPHost, cfg.SMTPPort, cfg.Keep)
	case "serve":
		if err := serve(log); err != nil {
			log.Error("aliaszero stopped", "err", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}

func serve(log *slog.Logger) error {
	cfg, err := config.Load(nil)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	rl := relay.New(relay.Config{
		Domain: cfg.Domain, Aliases: cfg.Aliases, Owners: cfg.Owners, ForwardTo: cfg.ForwardTo,
		ReplyPrefix: cfg.ReplyPrefix, RequireDKIM: cfg.RequireDKIM,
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
