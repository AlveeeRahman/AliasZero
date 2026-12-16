package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/directsend"
)

// probePort25 checks that port 25 of a host answers. Tests replace it.
var probePort25 = directsend.ProbePort25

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
	say("ok", "direct delivery says %s in EHLO. The IP mail leaves from (this server, or the WireGuard or SOCKS5 exit) must be in each domain's SPF record, and its reverse DNS must name %s", cfg.EHLOName, cfg.EHLOName)
	if cfg.DANEResolver != "" {
		say("ok", "DANE TLSA records are checked through %s, which must be a DNSSEC-validating resolver on this machine", cfg.DANEResolver)
	}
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
	dial, err := outDialer(cfg)
	if err != nil {
		say("FAIL", "ALIASZERO_SOCKS5: %v", err)
		return
	}
	via := ""
	if cfg.SOCKS5 != "" {
		via = " through the SOCKS5 proxy"
	}
	if err := probePort25(ctx, dial, host); err != nil {
		say("WARN", "port 25 to %s did not answer%s (%v). Many clouds block it. Incoming mail is not affected, and replies wait in the queue for up to 4 days. Send port 25 through an exit server, over WireGuard or ALIASZERO_SOCKS5, see the docs page Sending mail", host, via, err)
		return
	}
	say("ok", "port 25 to %s answers%s, so direct delivery can leave this machine", host, via)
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
	fmt.Fprintln(out, "Also list the public IP that mail leaves from (this server, or your exit server) in each domain's SPF record, and set that IP's reverse DNS to the EHLO name (ALIASZERO_EHLO_NAME, the domain by default).")
	return nil
}
