package spam

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

func TestCheckSendsTheSendingServerWhenKnown(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, `{"score":0,"required_score":15,"action":"no action"}`)
	}))
	t.Cleanup(srv.Close)
	c := &Rspamd{URL: srv.URL, HTTP: srv.Client()}

	env := relay.SpamEnvelope{From: "jane@customer.example", Rcpt: "support@example.com", IP: netip.MustParseAddr("198.51.100.7"), Helo: "mail.customer.example"}
	if _, err := c.Check(context.Background(), env, []byte(mail)); err != nil {
		t.Fatal(err)
	}
	if got.Get("IP") != "198.51.100.7" || got.Get("Helo") != "mail.customer.example" || got.Get("Settings") != noHostOrSpamhaus {
		t.Fatalf("headers %v", got)
	}

	env.IP, env.Helo = netip.Addr{}, ""
	if _, err := c.Check(context.Background(), env, []byte(mail)); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["Ip"]; ok || got.Get("Helo") != "" {
		t.Fatalf("no IP known, but sent %v", got)
	}
}
