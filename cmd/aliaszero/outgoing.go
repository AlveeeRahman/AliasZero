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
	say("ok", "direct delivery says %s in EHLO. The IP mail leaves from (this server, or the WireGuard or SOCKS5 exit) must be in each domain's SPF record, and its reverse DNS must name %s", cfg.EHLOName, cfg.EHLOName)
	if al, ok := lookup.(addrLookup); ok {
		fcrdnsCheck(cfg.EHLOName, al, say)
	}
	if cfg.DANEResolver != "" {
		say("ok", "DANE TLSA records are checked through %s, which must be a DNSSEC-validating resolver on this machine", cfg.DANEResolver)
	}
	if cfg.ForwardTo == "" {
		return
	}
	via := ""
	if cfg.SOCKS5 != "" {
		via = " through the SOCKS5 proxy"
	}
	host, err := port25Check(cfg, lookup)
	var lerr lookupError
	switch {
	case errors.As(err, &lerr):
		say("WARN", "could not look up the mail servers of the owner mailbox's domain to test port 25: %v", lerr.err)
	case errors.Is(err, errSOCKS5):
		say("FAIL", "%v", err)
	case err != nil && cfg.CanRelay():
		say("WARN", "port 25 to %s did not answer%s (%v), so with ALIASZERO_SEND=auto mail goes out through the SMTP relay %s. Incoming mail is not affected", host, via, err, cfg.SMTPHost)
	case err != nil:
		say("WARN", "port 25 to %s did not answer%s (%v). Many clouds block it. Incoming mail is not affected, and replies wait in the queue for up to 4 days. Send port 25 through an exit server, over WireGuard or ALIASZERO_SOCKS5, or set up an SMTP relay such as Resend, see the docs page Sending mail", host, via, err)
	default:
		say("ok", "port 25 to %s answers%s, so direct delivery can leave this machine", host, via)
	}
}

// lookupError is a failed MX lookup while testing port 25.
type lookupError struct{ err error }

func (e lookupError) Error() string { return "MX lookup: " + fmt.Sprint(e.err) }

var errSOCKS5 = errors.New("ALIASZERO_SOCKS5")

// port25Check opens port 25 to the first mail server of the owner mailbox's
// domain, through the SOCKS5 proxy when one is set, reads the greeting and
// sends nothing. It returns the host it tried.
func port25Check(cfg config.Config, lookup dnsLookup) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mx, err := lookup.MX(ctx, addrDomain(cfg.ForwardTo))
	if err == nil && len(mx) == 0 {
		err = errors.New("no MX records")
	}
	if err != nil {
		return "", lookupError{err}
	}
	host := strings.TrimSuffix(mx[0], ".")
	dial, err := outDialer(cfg)
	if err != nil {
		return host, fmt.Errorf("%w: %v", errSOCKS5, err)
	}
	return host, probePort25(ctx, dial, host)
}

// pickSend decides how mail leaves for this run. ALIASZERO_SEND=relay or
// direct is taken as set. With auto, a setup that has only one of the two
// uses it. One that has both delivers mail itself when port 25 answers (through
// the SOCKS5 proxy if set), and otherwise falls back to the SMTP relay. The
// choice holds until the next start, so a mail never changes route halfway.
func pickSend(cfg config.Config, lookup dnsLookup) (mode, why string) {
	switch {
	case cfg.Send != "auto":
		return cfg.Send, "ALIASZERO_SEND=" + cfg.Send
	case !cfg.CanDirect():
		return "relay", "only an SMTP relay is set up"
	case !cfg.CanRelay():
		return "direct", "only direct delivery is set up"
	}
	if host, err := port25Check(cfg, lookup); err != nil {
		if host == "" {
			return "relay", fmt.Sprintf("port 25 could not be tested (%v), so the SMTP relay sends", err)
		}
		return "relay", fmt.Sprintf("port 25 to %s did not answer (%v), so the SMTP relay sends", host, err)
	}
	return "direct", "port 25 answers, so AliasZero delivers mail itself"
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

// addrLookup is the address part of DNS the reverse-DNS check needs.
type addrLookup interface {
	Host(ctx context.Context, name string) ([]string, error)
	Addr(ctx context.Context, ip string) ([]string, error)
}

// fcrdnsCheck checks forward-confirmed reverse DNS for the EHLO name: each
// address the name has must have a PTR record that names it again and
// resolves back to that same address. Large mailbox providers refuse or
// junk mail from an IP without it.
func fcrdnsCheck(ehlo string, l addrLookup, say func(level, msg string, a ...any)) {
	name := strings.ToLower(strings.TrimSuffix(ehlo, "."))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ips, err := l.Host(ctx, name)
	if err != nil || len(ips) == 0 {
		say("WARN", "the EHLO name %s has no address in DNS, so its reverse DNS can't be checked. Give it an A record for the IP mail leaves from", name)
		return
	}
	for _, ip := range ips {
		ptrs, err := l.Addr(ctx, ip)
		if err != nil || len(ptrs) == 0 {
			say("WARN", "%s (the address of %s) has no reverse DNS. Ask whoever runs that IP to set its PTR record to %s", ip, name, name)
			continue
		}
		named := false
		for _, p := range ptrs {
			if strings.ToLower(strings.TrimSuffix(p, ".")) == name {
				named = true
			}
		}
		// ip came from looking up name, so a PTR that names it again is
		// forward-confirmed.
		if !named {
			say("WARN", "the reverse DNS of %s names %s, not the EHLO name %s. Set its PTR record to %s", ip, strings.TrimSuffix(ptrs[0], "."), name, name)
			continue
		}
		say("ok", "reverse DNS of %s names %s and resolves back to it (forward-confirmed). If mail leaves through an exit server, its IP needs the same", ip, name)
	}
}
