package spam

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

const mail = "From: jane@customer.example\r\nSubject: hi\r\n\r\nhello\r\n"

func fake(t *testing.T, status int, answer string) *Rspamd {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/checkv2" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("From") != "jane@customer.example" || r.Header.Get("Rcpt") != "support@example.com" || r.Header.Get("Settings") != `{"groups_disabled":["hfilter","spamhaus"]}` {
			t.Errorf("headers %v", r.Header)
		}
		if b, _ := io.ReadAll(r.Body); string(b) != mail {
			t.Errorf("body %q", b)
		}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	return &Rspamd{URL: srv.URL, HTTP: srv.Client()}
}

func check(c *Rspamd) (relay.SpamVerdict, error) {
	return c.Check(context.Background(), relay.SpamEnvelope{From: "jane@customer.example", Rcpt: "support@example.com"}, []byte(mail))
}

func TestCheckReadsTheVerdict(t *testing.T) {
	c := fake(t, 200, `{"is_skipped":false,"score":11.5,"required_score":15,"action":"add header",
		"symbols":{"BAYES_SPAM":{"name":"BAYES_SPAM","score":5.1},"R_DKIM_ALLOW":{"name":"R_DKIM_ALLOW","score":-0.2},
		"URIBL_BLACK":{"name":"URIBL_BLACK","score":7.5},"A":{"score":1},"B":{"score":1},"C":{"score":1},"D":{"score":0.5}}}`)
	v, err := check(c)
	if err != nil {
		t.Fatal(err)
	}
	want := relay.SpamVerdict{Action: relay.SpamAddHeader, Score: 11.5, Required: 15, Symbols: []string{"URIBL_BLACK", "BAYES_SPAM", "A", "B", "C"}}
	if !reflect.DeepEqual(v, want) {
		t.Fatalf("got %+v", v)
	}
}

func TestSkippedMailIsClean(t *testing.T) {
	v, err := check(fake(t, 200, `{"is_skipped":true}`))
	if err != nil || v.Action != relay.SpamNoAction {
		t.Fatalf("%+v %v", v, err)
	}
}

// rspamd 3.8 answers GTUBE with is_skipped and a passthrough reject. The
// action stands even though the other rules were skipped.
func TestASkippedRejectStands(t *testing.T) {
	v, err := check(fake(t, 200, `{"passthrough_module":"GTUBE","is_skipped":true,"score":15.0,"required_score":15.0,"action":"reject",
		"symbols":{"GTUBE":{"name":"GTUBE","score":0.0,"metric_score":0.0}},"messages":{"smtp_message":"Gtube pattern"}}`))
	if err != nil || v.Action != relay.SpamReject || v.Score != 15 {
		t.Fatalf("%+v %v", v, err)
	}
	v, err = check(fake(t, 200, `{"is_skipped":true,"action":"soft reject"}`))
	if err != nil || v.Action != relay.SpamSoftReject {
		t.Fatalf("no score: %+v %v", v, err)
	}
}

func TestBadAnswersAreErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"server error":  {500, `{}`},
		"not json":      {200, `<html>`},
		"no action":     {200, `{"score":3}`},
		"no score":      {200, `{"action":"reject"}`},
		"empty":         {200, ``},
		"auth required": {403, `{"error":"unauthorized"}`},
	} {
		if _, err := check(fake(t, tc.status, tc.body)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestUnreachableScannerIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if _, err := check(&Rspamd{URL: url}); err == nil {
		t.Fatal("no error")
	}
}

func TestParseURL(t *testing.T) {
	good := map[string]string{
		"http://127.0.0.1:11333":      "http://127.0.0.1:11333",
		"http://localhost:11333/":     "http://localhost:11333",
		"http://[::1]:11333":          "http://[::1]:11333",
		" https://rspamd.example/x/ ": "https://rspamd.example/x",
	}
	for in, want := range good {
		if got, err := ParseURL(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{
		"http://rspamd.example:11333",
		"http://localhost.attacker.example",
		"ftp://127.0.0.1",
		"127.0.0.1:11333",
		"https://user:pass@rspamd.example",
		"https://rspamd.example/?x=1",
		"https://rspamd.example/#a",
		"https://",
	} {
		if _, err := ParseURL(in); err == nil || strings.Contains(err.Error(), "pass") {
			t.Errorf("%q accepted or error leaks it: %v", in, err)
		}
	}
}
