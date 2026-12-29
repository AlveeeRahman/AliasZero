// Command aliaszero-devserver runs the real AliasZero HTTP endpoint and relay
// on your own machine, with an outbox in memory instead of SMTP. It exists so
// the client packages under clients/ and the examples can be tested end to
// end without an SMTP relay, Cloudflare or any mailbox. Never deploy it.
//
//	aliaszero-devserver [-listen 127.0.0.1:8099] [-secret ...]
//
// Besides GET /healthz and POST /inbound, which behave exactly as in
// production, it serves two test-only routes:
//
//	GET  /_dev/outbox   every message the relay would have sent, as JSON
//	POST /_dev/reset    empty the outbox
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"sync"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/server"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// DefaultSecret is the test secret the client test suites expect. It is
// public on purpose and must never be used on a real server.
const DefaultSecret = "aliaszero-dev-secret-do-not-use-in-production"

type sentMessage struct {
	From string `json:"from"`
	Rcpt string `json:"rcpt"`
	Raw  string `json:"raw"`
}

type outbox struct {
	mu  sync.Mutex
	out []sentMessage
}

func (o *outbox) Send(_ context.Context, from, rcpt string, raw []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.out = append(o.out, sentMessage{From: from, Rcpt: rcpt, Raw: string(raw)})
	return nil
}

func (o *outbox) list() []sentMessage {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]sentMessage{}, o.out...)
}

func (o *outbox) reset() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.out = nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8099", "address to listen on (loopback only)")
	secret := flag.String("secret", envOr("ALIASZERO_SECRET", DefaultSecret), "shared secret")
	domain := flag.String("domain", "example.com", "support domain")
	alias := flag.String("alias", "Example Support <support@example.com>", "support address")
	owner := flag.String("owner", "owner@gmail.example", "owner mailbox")
	flag.Parse()

	if err := run(*listen, *secret, *domain, *alias, *owner); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(listen, secret, domain, aliasStr, owner string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("devserver only listens on loopback, not %q", host)
	}
	a, err := mail.ParseAddress(aliasStr)
	if err != nil {
		return fmt.Errorf("alias: %w", err)
	}
	dir, err := os.MkdirTemp("", "aliaszero-dev-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	key, _ := seal.ParseKey(seal.NewKeyHex())
	sl, err := seal.New(key)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(dir, "dev.db"), sl)
	if err != nil {
		return err
	}
	defer st.Close()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	box := &outbox{}
	rl := relay.New(relay.Config{
		Domain: domain, Aliases: []*mail.Address{a}, Owners: []string{owner}, ForwardTo: owner,
		ReplyPrefix: "reply+", RequireDKIM: false,
	}, st, box, log)

	mux := http.NewServeMux()
	mux.Handle("/", (&server.Server{Secret: []byte(secret), Relay: rl, Log: log}).Routes())
	mux.HandleFunc("GET /_dev/outbox", func(w http.ResponseWriter, _ *http.Request) {
		// The outbox holds whatever mail was posted, so the answer is JSON
		// that no browser may read as a page (json escapes <, > and &).
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(box.list())
	})
	mux.HandleFunc("POST /_dev/reset", func(w http.ResponseWriter, _ *http.Request) {
		box.reset()
		w.WriteHeader(http.StatusNoContent)
	})

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	log.Info("aliaszero devserver listening", "addr", ln.Addr().String(), "dkim_check", false)
	srv := server.NewHTTPServer("", mux, log)
	return srv.Serve(ln)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
