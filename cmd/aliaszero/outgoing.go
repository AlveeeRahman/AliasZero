package main

import (
	"context"
	"crypto/rsa"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/directsend"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// probePort25 checks that port 25 of a host answers. Tests replace it.
var probePort25 = directsend.ProbePort25

// seenIP asks a mail server which IP our connection came from. Tests
// replace it.
var seenIP = askSeenIP

// askSeenIP opens port 25 to host, says EHLO and reads the address the
// server reports seeing. Gmail, Microsoft and Exim put it in brackets in
// the EHLO reply ("[192.0.2.7]"). It returns "" when the reply names none.
// It sends nothing but EHLO and QUIT.
func askSeenIP(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host, ehlo string) (string, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, "25"))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	tp := textproto.NewConn(conn)
	if _, _, err := tp.ReadResponse(220); err != nil {
		return "", err
	}
	if err := tp.PrintfLine("EHLO %s", ehlo); err != nil {
		return "", err
	}
	_, msg, err := tp.ReadResponse(250)
	_ = tp.PrintfLine("QUIT")
	if err != nil {
		return "", err
	}
	return bracketIP(msg), nil
}

// bracketIP finds the first [address] in an EHLO reply that is an IP.
func bracketIP(msg string) string {
	for {
		i := strings.IndexByte(msg, '[')
		if i < 0 {
			return ""
		}
		msg = msg[i+1:]
		j := strings.IndexByte(msg, ']')
		if j < 0 {
			return ""
		}
		v := msg[:j]
		if len(v) > 5 && strings.EqualFold(v[:5], "IPv6:") {
			v = v[5:]
		}
		if ip := net.ParseIP(v); ip != nil {
			return ip.String()
		}
		msg = msg[j+1:]
	}
}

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
// daneDoctor checks ALIASZERO_DANE_RESOLVER whenever it is set. Direct
// delivery checks DANE through it, and Line's fallback guard counts DANE
// only through it in every send mode, so a resolver that does not validate
// matters with an SMTP relay too.
func daneDoctor(cfg config.Config, say func(level, msg string, a ...any)) {
	if cfg.DANEResolver == "" {
		return
	}
	say("ok", "DANE TLSA records are checked through %s, which must be DNSSEC-validating resolvers on this machine", cfg.DANEResolver)
	resolverDoctor("ALIASZERO_DANE_RESOLVER", cfg.DANEResolver, "the DANE check", true, say)
}

func directDoctor(cfg config.Config, domains []string, lookup dnsLookup, say func(level, msg string, a ...any)) {
	type dkimSet struct{ setting, file, selector string }
	sets := []dkimSet{{"ALIASZERO_DKIM_KEY", cfg.DKIMKey, cfg.DKIMSelector}}
	if cfg.DKIMKeyNext != "" {
		sets = append(sets, dkimSet{"ALIASZERO_DKIM_KEY_NEXT", cfg.DKIMKeyNext, cfg.DKIMSelectorNext})
	}
	recs := make([]string, len(sets))
	rsaKey := make([]bool, len(sets))
	for i, ks := range sets {
		key, err := directsend.LoadKey(ks.file)
		if err != nil {
			say("FAIL", "%s: %v. Make one with: aliaszero dkim-key --selector %s %s", ks.setting, err, ks.selector, ks.file)
			return
		}
		if recs[i], err = directsend.Record(key); err != nil {
			say("FAIL", "%s: %v", ks.setting, err)
			return
		}
		_, rsaKey[i] = key.(*rsa.PrivateKey)
	}
	// Ed25519 signs DKIM only (see directsend), so moving off RSA drops the
	// ARC set, and a receiver without Ed25519 support then finds no
	// signature it can check.
	if len(sets) == 2 && rsaKey[0] && !rsaKey[1] {
		say("WARN", "the current DKIM key is RSA but ALIASZERO_DKIM_KEY_NEXT is not. After the switch, forwards carry no ARC set and receivers that can't check Ed25519 see no valid signature. Rotate to a new RSA key instead")
	}
	if err := cfg.CheckDirectSource(); err != nil {
		say("WARN", "%v. aliaszero serve refuses to start with it, so run serve on the machine that has this address", err)
	}
	dualStackCheck(cfg, say)
	for _, dom := range domains {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		for i, ks := range sets {
			rec := recs[i]
			want := rec[strings.Index(rec, "p=")+2:]
			name := ks.selector + "._domainkey." + dom
			got, err := dkimKey(ctx, lookup, name)
			// During a rotation the next key's signature is extra: mail
			// still passes on the current one, so a missing next record
			// only means the switch can't happen yet.
			next := i > 0
			switch {
			case (err != nil || got == nil) && next:
				say("WARN", "no DKIM record at %s yet. Publish TXT %q, and wait for it to show before you make it ALIASZERO_DKIM_KEY", name, rec)
			case err != nil || got == nil:
				say("WARN", "no DKIM record at %s, replies will fail DKIM. Add TXT %q", name, rec)
			case *got != want && next:
				say("WARN", "the DKIM record at %s is not the key in %s. Publish TXT %q before you make it ALIASZERO_DKIM_KEY", name, ks.file, rec)
			case *got != want:
				say("WARN", "the DKIM record at %s is not the key in %s, replies will fail DKIM. Publish TXT %q", name, ks.file, rec)
			case next:
				say("ok", "DKIM record at %s matches %s, so the rotation can move to it: see the docs page Sending mail, Rotate the DKIM key", name, ks.file)
			default:
				say("ok", "DKIM record at %s matches %s", name, ks.file)
			}
		}
		spfRecordCheck(ctx, dom, sendingProvider{}, false, lookup, say)
		cancel()
	}
	say("ok", "direct delivery says %s in EHLO. The IP mail leaves from (this server, or the WireGuard or SOCKS5 exit) must be in each domain's SPF record, and its reverse DNS must name %s", cfg.EHLOName, cfg.EHLOName)
	al, canPTR := lookup.(addrLookup)
	var ehloIPs []string
	if canPTR {
		ehloIPs = fcrdnsCheck(cfg.EHLOName, al, say)
		exitPTRCheck(cfg.EHLOName, ehloIPs, cfg.ExitIPs, "ALIASZERO_EXIT_IP", al, say)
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
		if !canPTR {
			return
		}
		// The receiving server reports the IP it saw, which is the real
		// exit even when nobody set ALIASZERO_EXIT_IP.
		dial, _ := outDialer(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		ip, err := seenIP(ctx, dial, host, cfg.EHLOName)
		cancel()
		switch {
		case err != nil || ip == "":
			say("ok", "%s did not say which IP it saw, so only the EHLO name's own addresses and ALIASZERO_EXIT_IP were checked for reverse DNS", host)
		case slices.Contains(ehloIPs, ip) || slices.Contains(cfg.ExitIPs, ip):
			say("ok", "%s saw this server's mail come from %s, which was checked above", host, ip)
		default:
			exitPTRCheck(cfg.EHLOName, ehloIPs, []string{ip}, host+" reports that mail leaves from it", al, say)
		}
	}
}

// exitPTRCheck checks the reverse DNS of the IPs mail really leaves from
// when they differ from the EHLO name's own addresses, as with an exit
// server or a NAT. Receiving servers look up the PTR of the connecting IP,
// so each must name the EHLO name, and that name must resolve back to the
// same IP (forward-confirmed reverse DNS). why says where the IP came from.
func exitPTRCheck(ehlo string, ehloIPs, exits []string, why string, l addrLookup, say func(level, msg string, a ...any)) {
	name := strings.ToLower(strings.TrimSuffix(ehlo, "."))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, ip := range exits {
		if slices.Contains(ehloIPs, ip) {
			continue
		}
		ptrs, err := l.Addr(ctx, ip)
		if err != nil || len(ptrs) == 0 {
			say("WARN", "%s (%s) has no reverse DNS. Ask whoever runs that IP to set its PTR record to %s, and give %s an A or AAAA record for it", ip, why, name, name)
			continue
		}
		named := false
		for _, p := range ptrs {
			if strings.ToLower(strings.TrimSuffix(p, ".")) == name {
				named = true
			}
		}
		if !named {
			say("WARN", "the reverse DNS of %s (%s) names %s, not the EHLO name %s. Set its PTR record to %s", ip, why, strings.TrimSuffix(ptrs[0], "."), name, name)
			continue
		}
		// The PTR names the EHLO name, but it is only confirmed when the
		// name also resolves to this IP.
		back, _ := l.Host(ctx, name)
		confirmed := false
		for _, v := range back {
			if p := net.ParseIP(v); p != nil && p.String() == ip {
				confirmed = true
			}
		}
		if !confirmed {
			say("WARN", "the reverse DNS of %s (%s) names %s, but %s does not resolve back to %s, so it is not forward-confirmed. Add an A or AAAA record for %s on %s", ip, why, name, name, ip, ip, name)
			continue
		}
		say("ok", "reverse DNS of %s (%s) names %s and resolves back to it (forward-confirmed)", ip, why, name)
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
//
// It returns the EHLO name's addresses, normalised.
func fcrdnsCheck(ehlo string, l addrLookup, say func(level, msg string, a ...any)) []string {
	name := strings.ToLower(strings.TrimSuffix(ehlo, "."))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	raw, err := l.Host(ctx, name)
	if err != nil || len(raw) == 0 {
		say("WARN", "the EHLO name %s has no address in DNS, so its reverse DNS can't be checked. Give it an A record for the IP mail leaves from", name)
		return nil
	}
	ips := make([]string, 0, len(raw))
	for _, v := range raw {
		if ip := net.ParseIP(v); ip != nil {
			ips = append(ips, ip.String())
		}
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
		say("ok", "reverse DNS of %s names %s and resolves back to it (forward-confirmed). If mail leaves through an exit server or a NAT, list that IP in ALIASZERO_EXIT_IP so it is checked too", ip, name)
	}
	return ips
}

// localAddrs lists this machine's addresses. Tests replace it.
var localAddrs = net.InterfaceAddrs

// dualStackCheck warns when direct delivery may leave over IPv4 or IPv6,
// since receivers such as Gmail want reverse DNS on each sending IP. It is
// quiet when a family or source address is set, and through SOCKS5, where
// the exit server picks.
func dualStackCheck(cfg config.Config, say func(level, msg string, a ...any)) {
	if cfg.SOCKS5 != "" || cfg.DirectIPFamily != "" || cfg.DirectSourceIP != "" {
		return
	}
	addrs, err := localAddrs()
	if err != nil {
		return
	}
	var v4, v6 bool
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || !n.IP.IsGlobalUnicast() {
			continue
		}
		if n.IP.To4() != nil {
			v4 = true // a private IPv4 address can still send through NAT
		} else if !n.IP.IsPrivate() {
			v6 = true
		}
	}
	if v4 && v6 {
		say("WARN", "this machine has IPv4 and public IPv6 addresses, so direct delivery may leave over either. Give each sending address reverse DNS naming %s and put it in SPF, or hold delivery to one with ALIASZERO_DIRECT_IP_FAMILY=ipv4 or ipv6 (and ALIASZERO_DIRECT_SOURCE_IP for one address)", cfg.EHLOName)
	}
}
