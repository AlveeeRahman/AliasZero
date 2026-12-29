package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/pipe"
)

const pipeUsage = `usage: aliaszero pipe COMMAND

  setup    make the Line key and a sealing key if they are missing, write
           the policy file, and print the settings and DNS records to add
  rotate   add a new sealing key now, drop expired ones, rewrite the policy
  check DOMAIN
           show whether mail to DOMAIN would be sealed, and why

setup takes --domain D, --line-key FILE, --dir DIR and --line-host HOST
when the settings file does not give them yet. Every command takes --env
FILE (default /etc/aliaszero/env). The guide is docs/V2-OWNER-PIPE.md.
`

// renewBefore is how long before the newest sealing key expires that a new
// one is made. Senders keep a policy for a day, so 10 days leaves every
// sender ample time to see the new key before the old one expires, with a
// key life of 30 days.
const renewBefore = 10 * 24 * time.Hour

// pipePolicyFile is where one domain's policy file is kept.
func pipePolicyFile(dir, domain string) string {
	return filepath.Join(dir, "policy", domain+".txt")
}

func pipeDomains(cfg config.Config) []string {
	out := []string{strings.ToLower(cfg.Domain)}
	for _, d := range cfg.MoreDomains {
		out = append(out, strings.ToLower(d))
	}
	return out
}

// pipeRefresh makes a new sealing key when the newest one is close to
// expiry (or always, with rotate), deletes keys long expired, and rewrites
// each domain's policy file when it changed. It returns each domain's TXT
// value and whether anything was written.
func pipeRefresh(dir string, id *line.Identity, domains []string, now time.Time, rotate bool) (map[string]string, bool, error) {
	ks := pipe.Keys{Dir: dir}
	keys, err := ks.Load()
	if err != nil {
		return nil, false, err
	}
	changed := false
	keys = currentSealKeys(keys, now)
	if rotate || len(keys) == 0 || keys[0].Public.Expires.Before(now.Add(renewBefore)) {
		k, err := pipe.NewSealKey(now)
		if err != nil {
			return nil, false, err
		}
		if err := ks.Add(k); err != nil {
			return nil, false, err
		}
		changed = true
	}
	gone, err := ks.Prune(now)
	if err != nil {
		return nil, false, err
	}
	changed = changed || len(gone) > 0
	if keys, err = ks.Load(); err != nil {
		return nil, false, err
	}
	keys = currentSealKeys(keys, now)
	signals := map[string]string{}
	for _, d := range domains {
		b := pipe.NewPolicy(d, id.Key, pipe.Published(keys, now), pipe.DefaultMaxAge).Marshal()
		signals[d] = pipe.Signal(b)
		path := pipePolicyFile(dir, d)
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
			continue
		}
		if err := writeFileAtomic(path, b, 0o644); err != nil {
			return nil, false, err
		}
		changed = true
	}
	return signals, changed, nil
}

// currentSealKeys leaves out keys that expire later than a key made now
// would, by more than a day of clock difference. Only an older version with
// a longer key life (2.2.2 made 90-day keys) makes such a key. Senders seal
// to the published key that expires last, so a long-lived key left in the
// policy would stay in use until it neared its end, and a rotation would not
// move senders off it. It is not published and does not count for renewal.
// Its private key file stays, so mail already sealed to it still opens,
// until Prune deletes it once it is long expired.
func currentSealKeys(keys []*pipe.SealKey, now time.Time) []*pipe.SealKey {
	limit := now.Add(pipe.SealKeyLife + 24*time.Hour)
	out := keys[:0:0]
	for _, k := range keys {
		if !k.Public.Expires.After(limit) {
			out = append(out, k)
		}
	}
	return out
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// pipeRun is the owner pipe as serve runs it.
type pipeRun struct {
	id    *line.Identity
	res   *pipe.Resolver
	keys  pipe.Keys
	stats *pipe.Stats
}

// pipeResolver builds the lookup for other domains. Pins set by hand in
// ALIASZERO_LINE_PEERS win over anything published.
func pipeResolver(cfg config.Config, log *slog.Logger) *pipe.Resolver {
	r := &pipe.Resolver{Pinned: map[string]string{}, Log: log}
	if cfg.PipeDir != "" {
		// Policies fetched from other domains are kept here, so a restart
		// does not forget them (RFC 8461 section 3.3).
		r.Keep = filepath.Join(cfg.PipeDir, "known")
	}
	for d, p := range cfg.LinePeers {
		r.Pinned[d] = p.Pin
	}
	server := cfg.PipeResolver
	if server == "" {
		server = pipe.LocalValidator("/etc/resolv.conf")
	}
	if server != "" {
		r.DANE = &pipe.DNSSEC{Server: server}
	}
	return r
}

// pipeStart loads the keys, makes sure the policy files are current, and
// returns nil when the pipe is off.
func pipeStart(cfg config.Config, log *slog.Logger) (*pipeRun, error) {
	if !cfg.Pipe {
		return nil, nil
	}
	id, err := line.LoadKeyFile(cfg.LineKey)
	if err != nil {
		return nil, err
	}
	if _, _, err := pipeRefresh(cfg.PipeDir, id, pipeDomains(cfg), time.Now(), false); err != nil {
		return nil, fmt.Errorf("owner pipe: %w", err)
	}
	pr := &pipeRun{id: id, res: pipeResolver(cfg, log), keys: pipe.Keys{Dir: cfg.PipeDir}, stats: &pipe.Stats{}}
	dane := "off (no DNSSEC validating resolver on this host)"
	if pr.res.DANE != nil {
		dane = "on"
	}
	log.Info("pipe: owner pipe on", "dir", cfg.PipeDir, "dane", dane, "pin", id.Pin)
	return pr, nil
}

// maintain renews the sealing key once a day while serve runs.
func (pr *pipeRun) maintain(ctx context.Context, cfg config.Config, log *slog.Logger) {
	if pr == nil {
		return
	}
	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			c := pr.stats.Snapshot()
			log.Info("pipe: counts since start", "sealed", c["sealed"], "plain_no_key", c["plain_no_key"], "plain_lookup_error", c["plain_lookup_error"], "opened", c["opened"], "refused", c["refused"])
			if _, changed, err := pipeRefresh(cfg.PipeDir, pr.id, pipeDomains(cfg), time.Now(), false); err != nil {
				log.Error("pipe: key renewal", "err", err)
			} else if changed {
				log.Info("pipe: sealing key renewed and policy rewritten")
			}
		}
	}()
}

func (pr *pipeRun) policies(cfg config.Config) map[string]string {
	if pr == nil {
		return nil
	}
	m := map[string]string{}
	for _, d := range pipeDomains(cfg) {
		m[d] = pipePolicyFile(cfg.PipeDir, d)
	}
	return m
}

// lineDiscover is the Line sender's hook: a domain with a published Line
// pin is reached over Line like a configured peer.
func (pr *pipeRun) lineDiscover() func(context.Context, string) (line.Peer, bool) {
	if pr == nil {
		return nil
	}
	return func(ctx context.Context, domain string) (line.Peer, bool) {
		t, err := pr.res.Lookup(pipe.WithKeep(ctx), domain)
		if err != nil {
			return line.Peer{}, false
		}
		p := line.Peer{Domain: domain, Pin: t.Pin}
		if t.PQKey != nil {
			// The policy binds its pq-key to this Line key, so the
			// handshake can be checked against it (ALPN2).
			if pin, err := line.PQPinOf(t.PQKey); err == nil {
				p.PQPin = pin
			}
		}
		return p, true
	}
}

// lineAccept is the Line listener's hook: a key that is not configured is
// taken for a sender domain that publishes it. A key that is not the one
// cached may be the domain's new key, so it is looked up once more past the
// cache (pipe.Resolver.Recheck). A key still not published gets the "not
// published" answer, which the sending client takes as a reason to use the
// normal SMTP path, not as a bounce (line.replyError).
func (pr *pipeRun) lineAccept() func(context.Context, string, string) bool {
	if pr == nil {
		return nil
	}
	return func(ctx context.Context, domain, pin string) bool {
		t, err := pr.res.Lookup(ctx, domain)
		if err == nil && t.Pin == pin {
			return true
		}
		if errors.Is(err, pipe.ErrBadDomain) {
			return false
		}
		t, err = pr.res.Recheck(ctx, domain)
		return err == nil && t.Pin == pin
	}
}

// pipeCmd is aliaszero pipe setup|rotate|check.
func pipeCmd(args []string, out io.Writer, now time.Time) error {
	if len(args) == 0 {
		return errors.New(pipeUsage)
	}
	switch args[0] {
	case "setup":
		return pipeSetup(args[1:], out, now)
	case "rotate":
		env, rest, err := flags("pipe rotate", args[1:])
		if err != nil || len(rest) != 0 {
			return errors.New(pipeUsage)
		}
		cfg, err := loadConfig(env)
		if err != nil {
			return err
		}
		if cfg.LineKey == "" {
			return errors.New("no ALIASZERO_LINE_KEY in the settings, run aliaszero pipe setup first")
		}
		id, err := line.LoadKeyFile(cfg.LineKey)
		if err != nil {
			return err
		}
		signals, _, err := pipeRefresh(cfg.PipeDir, id, pipeDomains(cfg), now, true)
		if err != nil {
			return err
		}
		chownLike(cfg.PipeDir, cfg.DBPath)
		fmt.Fprintln(out, "New sealing key made and the policy rewritten. The service serves the new file at once.")
		fmt.Fprintln(out, "Senders pick it up within a day. To tell them sooner, update the TXT record:")
		for _, d := range pipeDomains(cfg) {
			fmt.Fprintf(out, "  %s. TXT %q\n", pipe.SignalName(d), signals[d])
		}
		return nil
	case "check":
		env, rest, err := flags("pipe check", args[1:])
		if err != nil || len(rest) != 1 {
			return errors.New(pipeUsage)
		}
		cfg, err := loadConfig(env)
		if err != nil {
			return err
		}
		return pipeCheck(cfg, rest[0], out)
	}
	return errors.New(pipeUsage)
}

func pipeCheck(cfg config.Config, domain string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := pipeResolver(cfg, nil)
	// A check looks at what the domain publishes now, and leaves the
	// service's kept policies alone.
	r.Keep = ""
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	t, err := r.Lookup(ctx, d)
	if errors.Is(err, pipe.ErrNotPublished) {
		fmt.Fprintf(out, "%s publishes no owner pipe record (no %s TXT) and is not in ALIASZERO_LINE_PEERS.\nMail to it goes by SMTP, not sealed.\n", d, pipe.SignalName(d))
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s: Line key %s (from %s)\n", d, t.Pin, t.Source)
	if t.Seal != nil {
		fmt.Fprintf(out, "mail to %s is sealed to key %s, which expires %s\n", d, t.Seal.ID(), t.Seal.Expires.Format(time.RFC3339))
	} else if t.PolicyMissing && t.Signed {
		fmt.Fprintf(out, "%s publishes signed DANE records, but its policy can't be read now, so mail to it waits\n", d)
	} else {
		fmt.Fprintf(out, "%s publishes no sealing key this instance trusts, so mail to it is not sealed\n", d)
	}
	if t.LineKey != nil {
		fmt.Fprintf(out, "sealed mail signed by %s can be checked\n", d)
	}
	if r.DANE == nil {
		fmt.Fprintln(out, "DANE was not checked: no DNSSEC validating resolver on this host (set ALIASZERO_PIPE_RESOLVER)")
	}
	if t.Note != "" {
		fmt.Fprintf(out, "note: %s\n", t.Note)
	}
	return nil
}

func pipeSetup(args []string, out io.Writer, now time.Time) error {
	fs := flag.NewFlagSet("pipe setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	env := fs.String("env", DefaultEnvFile, "settings file")
	domain := fs.String("domain", "", "your mail domain (default ALIASZERO_DOMAIN)")
	keyPath := fs.String("line-key", "", "Line key file (default ALIASZERO_LINE_KEY, else /etc/aliaszero/line.key)")
	dir := fs.String("dir", "", "folder for sealing keys and the policy (default ALIASZERO_PIPE_DIR)")
	lineHost := fs.String("line-host", "", "host name your Line listener is reached at (default line.DOMAIN)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return fmt.Errorf("%v\n%s", err, pipeUsage)
	}
	cfg, cerr := loadConfig(*env)
	domains := pipeDomains(cfg)
	if *domain != "" {
		domains = []string{strings.ToLower(strings.TrimSuffix(*domain, "."))}
	}
	if domains[0] == "" {
		return fmt.Errorf("give --domain, or a settings file with ALIASZERO_DOMAIN (%v)", cerr)
	}
	if *keyPath == "" {
		*keyPath = cfg.LineKey
	}
	if *keyPath == "" {
		*keyPath = "/etc/aliaszero/line.key"
	}
	if *dir == "" {
		*dir = cfg.PipeDir
	}
	if *dir == "" || !filepath.IsAbs(*dir) || !filepath.IsAbs(*keyPath) {
		return errors.New("give full paths: --dir (for example /var/lib/aliaszero/pipe) and --line-key (for example /etc/aliaszero/line.key)")
	}

	id, err := line.LoadKeyFile(*keyPath)
	madeKey := false
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(*keyPath), 0o755); err != nil {
			return err
		}
		id, err = line.GenerateKeyFile(*keyPath)
		madeKey = true
	}
	if err != nil {
		return err
	}
	signals, _, err := pipeRefresh(*dir, id, domains, now, false)
	if err != nil {
		return err
	}
	if cfg.DBPath != "" {
		chownLike(*dir, cfg.DBPath)
		if madeKey {
			chownLike(*keyPath, cfg.DBPath)
		}
	}

	d := domains[0]
	host := *lineHost
	if host == "" {
		host = "line." + d
	}
	port := 7443
	if cfg.LineListen != "" {
		if _, p, err := net.SplitHostPort(cfg.LineListen); err == nil {
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
	}

	if madeKey {
		fmt.Fprintf(out, "Made the Line key %s.\n", *keyPath)
	}
	fmt.Fprintf(out, "Owner pipe ready for %s. Line key pin %s.\n\n", strings.Join(domains, ", "), id.Pin)
	fmt.Fprintf(out, "1. Add these lines to %s and restart the service:\n\n", *env)
	fmt.Fprintln(out, "   ALIASZERO_PIPE=on")
	fmt.Fprintf(out, "   ALIASZERO_LINE_KEY=%s\n", *keyPath)
	if *dir != cfg.PipeDir {
		fmt.Fprintf(out, "   ALIASZERO_PIPE_DIR=%s\n", *dir)
	}
	fmt.Fprintln(out, "\n2. Publish this DNS record (TXT) for each domain:")
	fmt.Fprintln(out)
	for _, dd := range domains {
		fmt.Fprintf(out, "   %s.  TXT  %q\n", pipe.SignalName(dd), signals[dd])
	}
	fmt.Fprintln(out, "\n3. Serve the policy file over HTTPS at:")
	fmt.Fprintln(out)
	for _, dd := range domains {
		fmt.Fprintf(out, "   https://%s%s\n", pipe.PolicyHost(dd), pipe.PolicyPath)
	}
	fmt.Fprintln(out, "\n   Point that host name at this server (it serves the file itself once the")
	fmt.Fprintln(out, "   pipe is on) with a TLS certificate for the name, or copy the file from")
	for _, dd := range domains {
		fmt.Fprintf(out, "   %s\n", pipePolicyFile(*dir, dd))
	}
	fmt.Fprintln(out, "   to any web host that answers for it. Redirects are not followed.")
	fmt.Fprintln(out, "\n4. To also take mail over Line (QUIC): Line sends in prefer mode by default")
	fmt.Fprintf(out, "   since 2.1.0. Set ALIASZERO_LINE_LISTEN=:%d, open UDP port %d in every\n", port, port)
	fmt.Fprintln(out, "   firewall in front of this server, and publish:")
	fmt.Fprintln(out)
	fmt.Fprintf(out, "   _aliaszero-line._udp.%s.  SRV  0 0 %d %s.\n", d, port, host)
	fmt.Fprintln(out, "\n   If the zone is signed with DNSSEC, also publish (DANE, the strongest proof):")
	fmt.Fprintf(out, "\n   %s  TLSA  %s\n", pipe.TLSAName(host, port), pipe.TLSARecord(id.Pin))
	fmt.Fprintf(out, "\n5. When the records are up, check from any AliasZero: aliaszero pipe check %s\n", d)
	fmt.Fprintln(out, "\nThe service makes a new sealing key 10 days before the old one expires and")
	fmt.Fprintln(out, "rewrites the policy itself. The TXT record does not need to change for that.")
	return nil
}

// chownLike gives path, and everything under it, the owner of ref when this
// runs as root, so the service can read what sudo made.
func chownLike(path, ref string) {
	if os.Geteuid() != 0 {
		return
	}
	uid, gid, ok := fileOwner(ref)
	if !ok {
		if uid, gid, ok = fileOwner(filepath.Dir(ref)); !ok {
			return
		}
	}
	_ = filepath.Walk(path, func(p string, _ os.FileInfo, err error) error {
		if err == nil {
			_ = os.Lchown(p, uid, gid)
		}
		return nil
	})
}

// pipeDoctor is doctor's owner pipe section.
func pipeDoctor(cfg config.Config, say func(level, msg string, a ...any), lookup dnsLookup) {
	if !cfg.Pipe {
		return
	}
	if autoKeyMissing(cfg) {
		say("ok", "owner pipe: on by default, serve makes the Line key and the sealing key on first start. To receive over Line and get sealed mail, publish the records: run aliaszero pipe setup")
		return
	}
	id, err := line.LoadKeyFile(cfg.LineKey)
	if err != nil {
		say("FAIL", "owner pipe: Line key: %v", err)
		return
	}
	all, err := pipe.Keys{Dir: cfg.PipeDir}.Load()
	keys := currentSealKeys(all, time.Now())
	switch {
	case err != nil:
		say("FAIL", "owner pipe: sealing keys: %v", err)
		return
	case len(all) == 0:
		say("WARN", "owner pipe: no sealing key yet in %s, run aliaszero pipe setup or start the service", cfg.PipeDir)
	case len(keys) == 0:
		say("WARN", "owner pipe: sealing key %s was made by an older version and lasts longer than new keys do, the service publishes a new one in its place on its next start", all[0].Public.ID())
	case keys[0].Public.Expires.Before(time.Now()):
		say("FAIL", "owner pipe: the newest sealing key expired %s, run aliaszero pipe rotate", keys[0].Public.Expires.Format(time.RFC3339))
	default:
		say("ok", "owner pipe: sealing key %s, expires %s", keys[0].Public.ID(), keys[0].Public.Expires.Format(time.RFC3339))
	}
	for _, d := range pipeDomains(cfg) {
		b, err := os.ReadFile(pipePolicyFile(cfg.PipeDir, d))
		if err != nil {
			say("WARN", "owner pipe: no policy file for %s yet: %v", d, err)
			continue
		}
		p, err := pipe.ParsePolicy(b)
		if err != nil || p.LinePin() != id.Pin {
			say("FAIL", "owner pipe: policy file for %s does not match the Line key, run aliaszero pipe setup", d)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		txts, _ := lookup.TXT(ctx, pipe.SignalName(d))
		cancel()
		found := false
		for _, t := range txts {
			if _, ok := pipe.ParseSignal(t); ok {
				found = true
			}
		}
		if !found {
			say("WARN", "owner pipe: %s has no %s TXT record yet, so other owners will not seal mail to it (aliaszero pipe setup prints it)", d, pipe.SignalName(d))
			continue
		}
		say("ok", "owner pipe: %s publishes its TXT record, policy served from https://%s%s", d, pipe.PolicyHost(d), pipe.PolicyPath)
	}
	if d, ok := pipeResolver(cfg, nil).DANE.(*pipe.DNSSEC); !ok || d == nil {
		say("ok", "owner pipe: no DNSSEC validating resolver on this host, so DANE is not checked; HTTPS policies still work")
	} else {
		resolverDoctor("ALIASZERO_PIPE_RESOLVER", d.Server, "mail to and from domains that run the pipe", cfg.PipeResolver != "", say)
	}
}
