package spam

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

func spamhausServer(t *testing.T, answer string, settings *string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*settings = r.Header.Get("Settings")
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestSpamhausRulesAreSkippedUnlessTurnedOn(t *testing.T) {
	var settings string
	url := spamhausServer(t, `{"score":0,"required_score":15,"action":"no action"}`, &settings)
	env := relay.SpamEnvelope{From: "jane@customer.example", Rcpt: "support@example.com"}
	for _, on := range []bool{false, true} {
		c := &Rspamd{URL: url, Spamhaus: on}
		if _, err := c.Check(context.Background(), env, []byte(mail)); err != nil {
			t.Fatal(err)
		}
		want := `{"groups_disabled":["hfilter","spamhaus"]}`
		if on {
			want = `{"groups_disabled":["hfilter"]}`
		}
		if settings != want {
			t.Fatalf("spamhaus %v: Settings %q", on, settings)
		}
	}
}

func TestSpamhausRefusalIsReported(t *testing.T) {
	env := relay.SpamEnvelope{From: "jane@customer.example", Rcpt: "support@example.com"}
	cases := []struct {
		symbols string
		on      bool
		want    string
	}{
		{`"RBL_SPAMHAUS_BLOCKED_OPENRESOLVER":{"score":0},"DBL_BLOCKED_OPENRESOLVER":{"score":0}`, true, relay.ListOpenResolver},
		{`"RECEIVED_SPAMHAUS_BLOCKED":{"score":0}`, true, relay.ListOverLimit},
		{`"DBL_BLOCKED":{"score":0},"RECEIVED_SPAMHAUS_BLOCKED_OPENRESOLVER":{"score":0}`, true, relay.ListOpenResolver},
		{`"RBL_SPAMHAUS_SBL":{"score":4}`, true, ""},
		{`"RBL_SPAMHAUS_BLOCKED_OPENRESOLVER":{"score":0}`, false, ""},
	}
	for _, tc := range cases {
		var settings string
		url := spamhausServer(t, `{"score":0,"required_score":15,"action":"no action","symbols":{`+tc.symbols+`}}`, &settings)
		v, err := (&Rspamd{URL: url, Spamhaus: tc.on}).Check(context.Background(), env, []byte(mail))
		if err != nil || v.ListRefused != tc.want {
			t.Fatalf("%s on=%v: got %q %v, want %q", tc.symbols, tc.on, v.ListRefused, err, tc.want)
		}
	}
}
