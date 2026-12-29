package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/mxsec"
	"github.com/AlveeeRahman/AliasZero/internal/pipe"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// lineStatusFile is where serve writes Line's counts, next to the database,
// for aliaszero line status and doctor.
func lineStatusFile(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.DBPath), "line-status.json")
}

// lineRun is Line as serve runs it.
type lineRun struct {
	id     *line.Identity
	client *line.Client
	stats  *line.Stats
	// done is closed when the status writer started by start has written
	// its last file and stopped.
	done chan struct{}
}

// wait blocks until the status writer has stopped, or ctx ends. It returns
// at once when start was not called.
func (r *lineRun) wait(ctx context.Context) {
	if r == nil || r.done == nil {
		return
	}
	select {
	case <-r.done:
	case <-ctx.Done():
	}
}

// lineSender wraps the SMTP sender in a Line sender when ALIASZERO_LINE is
// on. With Line off and no listener it returns smtp unchanged and a nil run.
// pr, when the pipe is on, finds Line peers that publish their key and
// lets a fallback to a sealed domain through.
func lineSender(cfg config.Config, smtp relay.Sender, pr *pipeRun, log *slog.Logger) (relay.Sender, *lineRun, error) {
	if cfg.Line == "off" && cfg.LineListen == "" {
		return smtp, nil, nil
	}
	id, err := line.LoadKeyFile(cfg.LineKey)
	if err != nil {
		return nil, nil, err
	}
	run := &lineRun{id: id, stats: &line.Stats{}}
	if cfg.Line == "off" {
		return smtp, run, nil
	}
	run.client = &line.Client{Identity: id, RequirePQ: cfg.LineRequirePQ}
	s := &line.Sender{
		Client: run.client, Peers: cfg.LinePeers, Discovery: &line.Discovery{},
		Fallback: smtp, Require: cfg.Line == "require", Stats: run.stats, Log: log,
		Discover: pr.lineDiscover(),
	}
	if !cfg.LineFallbackAny {
		// DANE counts only through the validating resolver that direct
		// sending trusts; without one, only MTA-STS enforce does.
		s.Guard = (&mxsec.Checker{Server: cfg.DANEResolver}).Protected
		if pr != nil {
			// A fallback to a domain with a trusted sealing key goes out
			// sealed (internal encryption), so it is protected too.
			s.Guard = pipe.Guard(pr.res, s.Guard)
		}
	}
	log.Info("line: sending to peers over QUIC", "mode", cfg.Line, "peers", len(cfg.LinePeers), "pin", id.Pin)
	return s, run, nil
}

// start runs the Line listener, if one is set, and writes the status file
// every minute and when ctx ends. wait waits for that last write.
// accept, when set, takes Line keys that a sender domain publishes.
func (r *lineRun) start(ctx context.Context, cfg config.Config, h line.Handler, accept func(context.Context, string, string) bool, log *slog.Logger) <-chan error {
	errc := make(chan error, 1)
	if r == nil {
		return errc
	}
	if cfg.LineListen != "" {
		peers := map[string][]string{}
		for d, p := range cfg.LinePeers {
			peers[p.Pin] = append(peers[p.Pin], d)
		}
		for _, ds := range peers {
			sort.Strings(ds)
		}
		srv := &line.Server{
			Identity: r.id, Domain: cfg.Domain, Peers: peers, Clients: cfg.LineClients,
			Handler: h, RequirePQ: cfg.LineRequirePQ, Stats: r.stats, Log: log,
			Discover: accept,
		}
		go func() {
			if err := srv.ListenAndServe(ctx, cfg.LineListen); err != nil {
				errc <- fmt.Errorf("line listener: %w", err)
			}
		}()
		log.Info("line: listening", "addr", cfg.LineListen, "pin", r.id.Pin)
	}
	path := lineStatusFile(cfg)
	r.done = make(chan struct{})
	go func() {
		defer close(r.done)
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				if err := r.stats.WriteFile(path); err != nil {
					log.Warn("line: status file", "err", err)
				}
				if r.client != nil {
					r.client.Close()
				}
				return
			case <-t.C:
			}
			if err := r.stats.WriteFile(path); err != nil {
				log.Warn("line: status file", "err", err)
			}
		}
	}()
	return errc
}

// lineCmd is aliaszero line keygen|pin|status.
func lineCmd(args []string, out io.Writer) error {
	const use = "usage: aliaszero line keygen FILE | pin FILE | status [--env FILE]"
	if len(args) == 0 {
		return errors.New(use)
	}
	switch args[0] {
	case "keygen":
		if len(args) != 2 {
			return errors.New(use)
		}
		id, err := line.GenerateKeyFile(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s\npin: %s\nGive the pin to each peer for its ALIASZERO_LINE_PEERS.\n", args[1], id.Pin)
		return nil
	case "pin":
		if len(args) != 2 {
			return errors.New(use)
		}
		id, err := line.LoadKeyFile(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintln(out, id.Pin)
		return nil
	case "status":
		env, _, err := flags("line status", args[1:])
		if err != nil {
			return err
		}
		cfg, err := loadConfig(env)
		if err != nil {
			return err
		}
		st, err := line.ReadStatus(lineStatusFile(cfg))
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("no Line status yet: the service writes it every minute while Line is on")
		}
		if err != nil {
			return err
		}
		printLineStatus(out, st)
		return nil
	}
	return errors.New(use)
}

func printLineStatus(out io.Writer, st line.Status) {
	fmt.Fprintf(out, "Line status written %s, counting since %s\n", st.Written.Format(time.RFC3339), st.Since.Format(time.RFC3339))
	fmt.Fprintf(out, "mail to domains that are not Line peers (SMTP, not a fallback): %d\n", st.NotLinePeer)
	for _, d := range sortedPeers(st) {
		p := st.Peers[d]
		fmt.Fprintf(out, "%s: delivered %d, failed %d, received %d, no Line record %d, fallback rate %.1f%%\n",
			d, p.Delivered, p.Failed, p.Received, p.NotAdvertised, 100*p.FallbackRate())
		if p.Delivered > 0 {
			fmt.Fprintf(out, "  delivery time median %.1f ms, p99 %.1f ms, packets lost %d of %d\n", p.MedianMS, p.P99MS, p.PacketsLost, p.PacketsSent)
		}
		reasons := make([]string, 0, len(p.Fallbacks))
		for r := range p.Fallbacks {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		for _, r := range reasons {
			fmt.Fprintf(out, "  fallback %s: %d\n", r, p.Fallbacks[r])
		}
	}
}

func sortedPeers(st line.Status) []string {
	ds := make([]string, 0, len(st.Peers))
	for d := range st.Peers {
		ds = append(ds, d)
	}
	sort.Strings(ds)
	return ds
}

// lineDoctor is doctor's Line section. say is doctor's printer.
func lineDoctor(cfg config.Config, say func(level, msg string, a ...any)) {
	if cfg.Line == "off" && cfg.LineListen == "" {
		return
	}
	if autoKeyMissing(cfg) {
		say("ok", "Line is on by default (prefer) and serve makes its key at %s on first start. Mail to a domain that publishes AliasZero records goes over Line, all other mail takes the normal path", cfg.LineKey)
		return
	}
	id, err := line.LoadKeyFile(cfg.LineKey)
	if err != nil {
		say("FAIL", "Line key: %v", err)
		return
	}
	pq := "post-quantum key exchange required"
	if !cfg.LineRequirePQ {
		say("WARN", "ALIASZERO_LINE_PQ=prefer: Line accepts a classical key exchange from a peer without post-quantum support")
		pq = "post-quantum key exchange preferred"
	}
	if cfg.Line == "prefer" {
		if cfg.LineFallbackAny {
			say("WARN", "ALIASZERO_LINE_FALLBACK=any: when Line can't be used, mail to a peer goes by SMTP even when that peer's domain has no MTA-STS enforce or DANE, so someone who blocks UDP can push it onto opportunistic TLS")
		} else {
			if cfg.DANEResolver != "" {
				say("ok", "Line falls back to SMTP only for peers whose domain has MTA-STS in enforce mode or DANE (ALIASZERO_LINE_FALLBACK=protected)")
			} else {
				say("ok", "Line falls back to SMTP only for peers whose domain has MTA-STS in enforce mode (ALIASZERO_LINE_FALLBACK=protected); DANE counts too once ALIASZERO_DANE_RESOLVER is set")
			}
		}
	}
	say("ok", "Line %s, %d peer(s), %s, this instance's pin %s", cfg.Line, len(cfg.LinePeers), pq, id.Pin)
	if cfg.LineListen != "" {
		say("ok", "Line listens on UDP %s, publish _aliaszero-line._udp.%s SRV pointing at it", cfg.LineListen, cfg.Domain)
	}
	st, err := line.ReadStatus(lineStatusFile(cfg))
	if err != nil {
		say("ok", "no Line status yet, the service writes it every minute")
		return
	}
	for _, d := range sortedPeers(st) {
		p := st.Peers[d]
		rate := p.FallbackRate()
		// Above 5% a peer is falling back far more often than the 3% to 5%
		// of networks that block UDP outright (RFC 9308 section 2) explain.
		level := "ok"
		if rate > 0.05 {
			level = "WARN"
		}
		say(level, "Line peer %s: fallback rate %.1f%% (%v), delivered %d", d, 100*rate, p.Fallbacks, p.Delivered)
	}
}

// autoLine makes the Line key on first start when Line and the owner pipe
// are on by default (cfg.LineAuto). If the key can't be made, both turn off
// and mail takes the normal path, so a default never stops serve.
func autoLine(cfg config.Config, log *slog.Logger) config.Config {
	if !cfg.LineAuto {
		if cfg.LineAutoOff != "" {
			log.Info("line: automatic Line and owner pipe off", "why", cfg.LineAutoOff)
		}
		return cfg
	}
	if _, err := os.Stat(cfg.LineKey); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(cfg.LineKey), 0o700); err != nil {
			log.Warn("line: could not make the folder for the Line key, automatic Line off", "err", err)
			return lineOff(cfg)
		}
		id, err := line.GenerateKeyFile(cfg.LineKey)
		if err != nil {
			log.Warn("line: could not make the Line key, automatic Line off", "err", err)
			return lineOff(cfg)
		}
		log.Info("line: made a Line key on first start", "path", cfg.LineKey, "pin", id.Pin)
		return cfg
	}
	if _, err := line.LoadKeyFile(cfg.LineKey); err != nil {
		log.Warn("line: could not read the Line key, automatic Line off", "err", err)
		return lineOff(cfg)
	}
	return cfg
}

// lineOff turns Line and the owner pipe off.
func lineOff(cfg config.Config) config.Config {
	cfg.Line, cfg.Pipe, cfg.LineListen = "off", false, ""
	return cfg
}

// autoKeyMissing is true when Line is on by default and its key has not been
// made yet, which serve does on first start.
func autoKeyMissing(cfg config.Config) bool {
	if !cfg.LineAuto {
		return false
	}
	_, err := os.Stat(cfg.LineKey)
	return errors.Is(err, fs.ErrNotExist)
}
