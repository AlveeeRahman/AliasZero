// Command contactform is a small Go web server with a contact form that
// reaches you through AliasZero, like any other support mail.
//
//	ALIASZERO_ENDPOINT=http://127.0.0.1:8090/inbound \
//	ALIASZERO_SECRET=... \
//	ALIASZERO_SUPPORT=support@example.com \
//	go run ./examples/contactform
//
// Then open http://127.0.0.1:8080. To try it with no mail at all, run
// cmd/aliaszero-devserver from the repository root and point
// ALIASZERO_ENDPOINT at it, with its test secret.
package main

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"time"

	aliaszero "github.com/AlveeeRahman/AliasZero/clients/go"
)

const page = `<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Contact us</title>
<style>body{font:16px system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}
label{display:block;margin-top:1rem}input,textarea{width:100%;padding:.5rem;font:inherit}
.hp{position:absolute;left:-10000px}button{margin-top:1rem;padding:.6rem 1.2rem;font:inherit}</style>
<h1>Contact us</h1>
<form id="f">
<label>Name <input name="name" required maxlength="100"></label>
<label>Email <input name="email" type="email" required maxlength="254"></label>
<label>Subject <input name="subject" maxlength="200"></label>
<label>Message <textarea name="message" rows="6" required></textarea></label>
<label class="hp" aria-hidden="true">Website <input name="website" tabindex="-1" autocomplete="off"></label>
<button>Send</button>
</form>
<p id="out" role="status"></p>
<script>
document.getElementById("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = Object.fromEntries(new FormData(e.target));
  const res = await fetch("/api/contact", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  const r = await res.json();
  document.getElementById("out").textContent = r.ok ? "Thanks, we got your message." : (r.error || Object.values(r.errors || {}).join(" "));
});
</script>`

func main() {
	client, err := aliaszero.New(aliaszero.Config{
		Endpoint:       os.Getenv("ALIASZERO_ENDPOINT"),
		Secret:         os.Getenv("ALIASZERO_SECRET"),
		SupportAddress: os.Getenv("ALIASZERO_SUPPORT"),
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(page))
	})
	mux.Handle("/api/contact", client.ContactHandler(aliaszero.HandlerOptions{
		OnResult: func(r *http.Request, res aliaszero.Response, err error) {
			if err != nil {
				slog.Warn("contact form", "status", res.Status, "err", err)
			}
		},
	}))

	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	slog.Info("contact form on http://" + addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
