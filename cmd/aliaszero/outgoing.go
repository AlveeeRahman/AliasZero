package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/directsend"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// probePort25 checks that port 25 of a host answers. Tests replace it.
var probePort25 = directsend.ProbePort25

// relayDoctor checks TLS to the SMTP relay without sending anything.
func relayDoctor(cfg config.Config, log *slog.Logger, say func(level, msg string, a ...any)) {
	pctx, pcancel := context.WithTimeout(context.Background(), 20*time.Second)
	info, err := probeSMTP(pctx, smtpRelay(cfg, log))
	pcancel()
	switch {
	case errors.Is(err, smtpout.ErrNotPostQuantum):
		say("FAIL", "SMTP relay %s: %s, but ALIASZERO_SMTP_PQ=require, so mail would not go out", cfg.SMTPHost, info)
	case err != nil && cfg.SMTPRequirePQ:
		say("FAIL", "SMTP relay %s: TLS with a post-quantum key exchange failed: %v", cfg.SMTPHost, err)
	case err != nil:
		say("WARN", "could not check TLS to the SMTP relay %s: %v", cfg.SMTPHost, err)
	case !info.PostQuantum():
		say("WARN", "SMTP relay %s: %s, no post-quantum key exchange on this hop", cfg.SMTPHost, info)
	default:
		say("ok", "SMTP relay %s: %s (post-quantum)", cfg.SMTPHost, info)
	}
}

// directDoctor checks what direct delivery needs: the DKIM key, its DNS
// record on every domain, and an open port 25.
func directDoctor(cfg config.Config, domains []string, lookup dnsLookup, say func(level, msg string, a ...any)) {
	key, err := directsend.LoadKey(cfg.DKIMKey)
	if err != nil {
		say("FAIL", "ALIASZERO_DKIM_KEY: %v. Make one with: aliaszero dkim-key %s", err, cfg.DKIMKey)
		return
	}
	rec, err := directsend.Record(key)
	if err != nil {
		say("FAIL", "ALIASZERO_DKIM_KEY: %v", err)
		return
	}
	want := rec[strings.Index(rec, "p=")+2:]
	for _, dom := range domains {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		name := cfg.DKIMSelector + "._domainkey." + dom
		got, err := dkimKey(ctx, lookup, name)
		switch {
		case err != nil || got == nil:
			say("WARN", "no DKIM record at %s, replies will fail DKIM. Add TXT %q", name, rec)
		case *got != want:
			say("WARN", "the DKIM record at %s is not the key in %s, replies will fail DKIM. Publish TXT %q", name, cfg.DKIMKey, rec)
		default:
			say("ok", "DKIM record at %s matches %s", name, cfg.DKIMKey)
		}
		spfRecordCheck(ctx, dom, sendingProvider{}, false, lookup, say)
		cancel()
	}
	say("ok", "direct delivery: the SPF record of each domain must list this server's public IP, and its reverse DNS should name %s", cfg.Domain)
	if cfg.ForwardTo == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dom := addrDomain(cfg.ForwardTo)
	mx, err := lookup.MX(ctx, dom)
	if err != nil || len(mx) == 0 {
		say("WARN", "could not look up the mail servers of the owner mailbox's domain to test port 25: %v", err)
		return
	}
	host := strings.TrimSuffix(mx[0], ".")
	if err := probePort25(ctx, host); err != nil {
		say("FAIL", "port 25 to %s did not answer (%v). Many clouds block it. Use a relay instead: ALIASZERO_SEND=relay with ALIASZERO_SMTP_HOST", host, err)
		return
	}
	say("ok", "port 25 to %s answers, so direct delivery can leave this machine", host)
}

// dkimKeyCmd makes the DKIM key for direct delivery, or reads it when the
// file is already there, and prints the DNS record for each domain.
func dkimKeyCmd(args []string, out io.Writer) error {
	set := flag.NewFlagSet("dkim-key", flag.ContinueOnError)
	env := set.String("env", DefaultEnvFile, "settings file, read for the domains when --domain is not given")
	sel := set.String("selector", "aliaszero", "DKIM selector, the same as ALIASZERO_DKIM_SELECTOR")
	doms := set.String("domain", "", "domains to print the record for, separated by ','")
	if err := set.Parse(args); err != nil {
		return err
	}
	if set.NArg() != 1 {
		return errors.New("usage: aliaszero dkim-key [--selector NAME] [--domain DOMAIN] FILE")
	}
	path := set.Arg(0)
	key, err := directsend.NewKey(path)
	made := err == nil
	if errors.Is(err, fs.ErrExist) {
		key, err = directsend.LoadKey(path)
	}
	if err != nil {
		return err
	}
	rec, err := directsend.Record(key)
	if err != nil {
		return err
	}
	var names []string
	for _, d := range strings.Split(*doms, ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			names = append(names, d)
		}
	}
	if len(names) == 0 {
		if cfg, err := loadConfig(*env); err == nil {
			names = cfg.Domains()
		} else {
			names = []string{"YOUR-DOMAIN"}
		}
	}
	if made {
		fmt.Fprintf(out, "Made %s. Keep it readable only by the aliaszero user, and set ALIASZERO_DKIM_KEY=%s\n", path, path)
	} else {
		fmt.Fprintf(out, "%s already exists, so it was kept. Its record:\n", path)
	}
	for _, d := range names {
		fmt.Fprintf(out, "%s._domainkey.%s TXT %q\n", *sel, d, rec)
	}
	fmt.Fprintln(out, "Also list this server's public IP in each domain's SPF record, and set its reverse DNS to the domain.")
	return nil
}
