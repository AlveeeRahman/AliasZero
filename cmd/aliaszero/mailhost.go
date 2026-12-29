package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/mailhost"
)

// envGetter returns the lookup the settings come from: the process
// environment, then the settings file when one is given and exists.
func envGetter(envFile string) (func(string) string, error) {
	if envFile == "" {
		return os.Getenv, nil
	}
	file, err := config.ReadEnvFile(envFile)
	if errors.Is(err, os.ErrNotExist) && envFile == DefaultEnvFile {
		return os.Getenv, nil
	}
	if err != nil {
		return nil, err
	}
	return config.WithFile(file), nil
}

// startMailhost runs the mail hosting panel beside the relay when
// ALIASZERO_MAILHOST=stalwart. A problem with it is logged and never stops
// the relay, which keeps forwarding mail either way. The returned function
// shuts the panel down.
func startMailhost(ctx context.Context, getenv func(string) string, relayDB string, log *slog.Logger) func(context.Context) {
	none := func(context.Context) {}
	mc, err := mailhost.LoadConfig(getenv, relayDB)
	if err != nil {
		log.Error("mail hosting: settings, the panel is not running", "err", err)
		return none
	}
	if !mc.Enabled {
		return none
	}
	backend, err := mc.Backend()
	if err != nil {
		log.Error("mail hosting: Stalwart secret, the panel is not running", "err", err)
		return none
	}
	if err := backend.Ping(ctx); err != nil {
		// The panel still starts: Stalwart may come up later, and each
		// action reports its own error to the customer.
		log.Warn("mail hosting: Stalwart does not answer yet", "err", err)
	} else {
		// The panel sets both again before it makes each mailbox.
		if err := backend.EnsureSendLimit(ctx, mc.SendsPerHour); err != nil {
			log.Warn("mail hosting: Stalwart sending limit not set yet", "err", err)
		}
		if settings, err := backend.EnsureMailChecks(ctx); err != nil {
			log.Warn("mail hosting: Stalwart checks against forged mail not set yet", "err", err)
		} else {
			mailhost.LogSettings(log, settings)
		}
	}
	st, err := mailhost.OpenStore(mc.DBPath)
	if err != nil {
		log.Error("mail hosting: database, the panel is not running", "err", err)
		return none
	}
	panel := &mailhost.Panel{Store: st, Backend: backend, Resolver: net.DefaultResolver, Log: log, SendsPerHour: mc.SendsPerHour, PublicURL: mc.PublicURL}
	// Mailboxes made before new ones lost their script rights get the same
	// rule, now and once a day after (mailboxes made by hand in Stalwart).
	lockScripts := func(ctx context.Context) {
		if _, err := panel.LockScripts(ctx); err != nil {
			log.Warn("mail hosting: could not check the filter scripts of hosted mailboxes, trying again later", "err", err)
		}
	}
	go lockScripts(ctx)
	srv := &http.Server{
		Addr: mc.Listen, Handler: panel.Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("mail hosting: panel stopped", "err", err)
		}
	}()
	log.Info("mail hosting panel listening", "addr", mc.Listen, "backend", "stalwart")
	// Each hour, check again the DNS records of every ready domain not
	// checked in the last day, so a customer whose record went missing
	// sees it on their panel and the operator sees it in the log.
	recheckCtx, stopRecheck := context.WithCancel(context.Background())
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		locked := time.Now()
		for {
			select {
			case <-recheckCtx.Done():
				return
			case <-t.C:
				if _, err := panel.Recheck(recheckCtx); err != nil && recheckCtx.Err() == nil {
					log.Error("mail hosting: daily DNS check", "err", err)
				}
				if time.Since(locked) >= mailhost.RecheckEvery {
					locked = time.Now()
					lockScripts(recheckCtx)
				}
			}
		}
	}()
	return func(shut context.Context) {
		stopRecheck()
		_ = srv.Shutdown(shut)
		_ = st.Close()
	}
}

// mailhostSummary is the check command's line about mail hosting.
func mailhostSummary(getenv func(string) string, relayDB string) string {
	mc, err := mailhost.LoadConfig(getenv, relayDB)
	switch {
	case err != nil:
		return fmt.Sprintf("mail hosting: settings have problems, the panel won't start: %v", err)
	case !mc.Enabled:
		return "mail hosting: off (ALIASZERO_MAILHOST)"
	}
	return fmt.Sprintf("mail hosting: on with Stalwart at %s, customer panel on %s (public address %s), limits for each new customer: domains %d, mailboxes %d, MB per mailbox %d, recipients each mailbox may send to an hour %d",
		mc.StalwartURL, mc.Listen, mc.PublicURL, mc.MaxDomains, mc.MaxMailboxes, mc.QuotaMB, mc.SendsPerHour)
}

// becomeDBOwner switches a command run as root to the user that owns the
// mail hosting database (or the relay's, before it exists), so the file
// stays the service's.
func becomeDBOwner(mailhostDB, relayDB string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	owned := mailhostDB
	if _, err := os.Stat(owned); err != nil {
		owned = relayDB
	}
	if uid, gid, ok := fileOwner(owned); ok && uid != 0 {
		if err := dropTo(uid, gid); err != nil {
			return fmt.Errorf("become the database owner: %w", err)
		}
	}
	return nil
}

// mailhostCmd runs aliaszero mailhost ...
func mailhostCmd(args []string, out io.Writer) error {
	env, rest, err := flags("mailhost", args)
	if err != nil {
		return err
	}
	getenv, err := envGetter(env)
	if err != nil {
		return err
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	mc, err := mailhost.LoadConfig(getenv, cfg.DBPath)
	if err != nil {
		return err
	}
	if !mc.Enabled {
		return errors.New("mail hosting is off: set ALIASZERO_MAILHOST=stalwart and the ALIASZERO_STALWART_* settings first (docs/MAILHOST.md)")
	}
	if len(rest) == 0 {
		return errors.New("usage: aliaszero mailhost customer NAME | customers | release DOMAIN | ping")
	}
	ctx := context.Background()
	if rest[0] == "ping" {
		b, err := mc.Backend()
		if err != nil {
			return err
		}
		if err := b.Ping(ctx); err != nil {
			return err
		}
		fmt.Fprintln(out, "Stalwart answers and takes the secret")
		// Ping sets what the relay sets when it starts, so it also checks
		// that the secret may change Stalwart's settings, and says what is
		// in place.
		if err := b.EnsureSendLimit(ctx, mc.SendsPerHour); err != nil {
			return fmt.Errorf("sending limit not set: %w", err)
		}
		fmt.Fprintf(out, "in place: each mailbox may send to %d recipients an hour, and mail its filter rules send is counted too\n", mc.SendsPerHour)
		settings, err := b.EnsureMailChecks(ctx)
		if err != nil {
			return fmt.Errorf("checks against forged mail not set: %w", err)
		}
		missing := 0
		for _, st := range settings {
			if st.OK {
				fmt.Fprintf(out, "in place: %s\n", st.Name)
				continue
			}
			missing++
			fmt.Fprintf(out, "NOT in place: %s. %s\n", st.Name, st.Note)
		}
		// Mailboxes made before new ones lost their script and sharing rights: the
		// domains come from the panel's database, when there is one.
		if _, err := os.Stat(mc.DBPath); err == nil {
			if err := becomeDBOwner(mc.DBPath, cfg.DBPath); err != nil {
				return err
			}
			st, err := mailhost.OpenStore(mc.DBPath)
			if err != nil {
				return err
			}
			ids, err := st.BackendDomainIDs(ctx)
			st.Close()
			if err != nil {
				return err
			}
			changes, err := b.LockUserScripts(ctx, ids)
			for _, c := range changes {
				fmt.Fprintf(out, "changed: %s\n", c)
			}
			if err != nil {
				return fmt.Errorf("filter scripts and shares of hosted mailboxes not checked: %w", err)
			}
			fmt.Fprintln(out, "in place: no hosted mailbox can save filter scripts of its own or share folders, none runs a script that could send as another customer, and none shares with another domain")
		}
		if missing > 0 {
			return fmt.Errorf("%d check(s) against forged mail are not in place on Stalwart, see above", missing)
		}
		return nil
	}
	if err := becomeDBOwner(mc.DBPath, cfg.DBPath); err != nil {
		return err
	}
	st, err := mailhost.OpenStore(mc.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	switch rest[0] {
	case "customer":
		if len(rest) != 2 {
			return errors.New("usage: aliaszero mailhost customer NAME")
		}
		token, err := st.AddCustomer(ctx, rest[1], mc.MaxDomains, mc.MaxMailboxes, mc.QuotaMB)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "panel link for %s (send it privately, anyone with it can manage the customer's mail):\n%s/c/%s\n", rest[1], mc.PublicURL, token)
		fmt.Fprintln(out, "running this again for the same name makes a new link and the old one stops working")
		return nil
	case "customers":
		list, err := st.Customers(ctx)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "no customers yet: aliaszero mailhost customer NAME")
			return nil
		}
		for _, c := range list {
			ds, err := st.Domains(ctx, c.ID)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "%s: domains %d of %d, mailboxes up to %d, %d MB each, since %s\n", c.Name, len(ds), c.MaxDomains, c.MaxMailboxes, c.QuotaMB, c.CreatedAt.Format("2006-01-02"))
			for _, d := range ds {
				state := "waiting for DNS"
				switch {
				case !d.LostAt.IsZero():
					state = "released, its ownership record stayed gone (" + d.LostAt.Format("2006-01-02") + ")"
				case !d.VerifiedAt.IsZero() && !d.HeldAt.IsZero():
					state = "held since " + d.HeldAt.Format("2006-01-02") + ": its SPF or DMARC record lets mail forged From it through, so no new mailboxes are made; Stalwart still delivers its mail"
				case !d.VerifiedAt.IsZero() && d.AuthFailing > 0:
					state = fmt.Sprintf("ready, but its SPF or DMARC record has let mail forged From it through for %d daily checks, so no new mailboxes are made", d.AuthFailing)
				case !d.VerifiedAt.IsZero() && d.OwnerMissing > 0:
					state = fmt.Sprintf("ready, but its ownership record has been gone for %d daily checks", d.OwnerMissing)
				case !d.VerifiedAt.IsZero():
					state = "ready"
				}
				fmt.Fprintf(out, "  %s %s\n", d.Name, state)
			}
		}
		return nil
	case "release":
		// For the operator, once a released domain's earlier mailboxes are
		// off the mail server: drop AliasZero's records of them so the
		// domain's new owner can carry on. Nothing on Stalwart is touched.
		if len(rest) != 2 {
			return errors.New("usage: aliaszero mailhost release DOMAIN")
		}
		n, err := st.DropReleased(ctx, rest[1])
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%s has no released records: only a domain released because its ownership record stayed gone can be dropped", rest[1])
		}
		fmt.Fprintf(out, "dropped the released records of %s. This changed nothing on Stalwart: make sure the earlier mailboxes there are moved or removed\n", rest[1])
		return nil
	}
	return errors.New("usage: aliaszero mailhost customer NAME | customers | release DOMAIN | ping")
}
