// Package spam asks a self-hosted rspamd how spammy a customer's mail is.
// rspamd is free and open source. The relay works without it: when the
// check fails or times out, the mail is forwarded as if it were clean.
package spam

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// Timeout bounds one check. A slow scanner must not hold up support mail.
const Timeout = 10 * time.Second

// noHostRules turns off the rules that judge the connecting host.
// noHostOrSpamhaus also turns off rspamd's Spamhaus rules, whose free public
// servers are only for non-commercial use. rspamd puts every Spamhaus rule
// it ships (zen.spamhaus.org and dbl.spamhaus.org) in the group "spamhaus",
// and with the group off it sends Spamhaus no query at all.
const (
	noHostRules      = `{"groups_disabled":["hfilter"]}`
	noHostOrSpamhaus = `{"groups_disabled":["hfilter","spamhaus"]}`
)

// maxAnswer caps rspamd's JSON answer.
const maxAnswer = 1 << 20

// Rspamd checks mail with rspamd's /checkv2 endpoint.
type Rspamd struct {
	URL  string // base address, for example http://127.0.0.1:11333
	HTTP *http.Client
	// Spamhaus lets rspamd's Spamhaus rules run (ALIASZERO_SPAM_SPAMHAUS).
	Spamhaus bool
}

// ParseURL checks a base address for rspamd. Plain http is allowed only to
// this machine, because the mail crosses the connection in full.
func ParseURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(s), "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("must be an address such as http://127.0.0.1:11333")
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return "", errors.New("plain http is allowed only to localhost, 127.0.0.1 or ::1, use https for another host")
		}
	default:
		return "", errors.New("must start with http:// or https://")
	}
	return u.String(), nil
}

type answer struct {
	Action   string   `json:"action"`
	Score    *float64 `json:"score"`
	Required float64  `json:"required_score"`
	Skipped  bool     `json:"is_skipped"`
	Symbols  map[string]struct {
		Score float64 `json:"score"`
	} `json:"symbols"`
}

// Check sends the mail with its envelope sender and recipient, and the
// sending server's IP and HELO name when the relay knows them.
func (c *Rspamd) Check(ctx context.Context, env relay.SpamEnvelope, raw []byte) (relay.SpamVerdict, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/checkv2", bytes.NewReader(raw))
	if err != nil {
		return relay.SpamVerdict{}, err
	}
	if env.From != "" {
		req.Header.Set("From", env.From)
	}
	req.Header.Set("Rcpt", env.Rcpt)
	if env.IP.IsValid() {
		// rspamd's protocol: IP is "the IP from which this message is
		// received", Helo the SMTP HELO. With them SPF and IP list rules run.
		req.Header.Set("IP", env.IP.String())
		if env.Helo != "" {
			req.Header.Set("Helo", env.Helo)
		}
	}
	// The relay never knows the sending server's resolved host name.
	// Without it rspamd's hfilter rules score every mail as coming from
	// an unknown host (2.5 points with rspamd 3.8's defaults), so they are
	// skipped. This replaces any settings rule rspamd would pick itself.
	if c.Spamhaus {
		req.Header.Set("Settings", noHostRules)
	} else {
		req.Header.Set("Settings", noHostOrSpamhaus)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return relay.SpamVerdict{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return relay.SpamVerdict{}, fmt.Errorf("rspamd answered %d", resp.StatusCode)
	}
	var a answer
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&a); err != nil {
		return relay.SpamVerdict{}, errors.New("rspamd answer is not valid JSON")
	}
	// is_skipped means rspamd stopped early. A pre-filter such as GTUBE or
	// an antivirus may still have set the action, and that action stands.
	if a.Skipped && a.Action == "" {
		return relay.SpamVerdict{Action: relay.SpamNoAction}, nil
	}
	if a.Skipped && a.Score == nil {
		a.Score = new(float64)
	}
	if a.Action == "" || a.Score == nil {
		return relay.SpamVerdict{}, errors.New("rspamd answer has no action or score")
	}
	v := relay.SpamVerdict{Action: a.Action, Score: *a.Score, Required: a.Required}
	if c.Spamhaus {
		v.ListRefused = spamhausRefusal(a)
	}
	// The few symbols that add most to the score, for the owner's header.
	type sym struct {
		name  string
		score float64
	}
	var syms []sym
	for name, s := range a.Symbols {
		if s.Score > 0 {
			syms = append(syms, sym{name, s.Score})
		}
	}
	sort.Slice(syms, func(i, j int) bool {
		if syms[i].score != syms[j].score {
			return syms[i].score > syms[j].score
		}
		return syms[i].name < syms[j].name
	})
	for i := 0; i < len(syms) && i < 5; i++ {
		v.Symbols = append(v.Symbols, syms[i].name)
	}
	return v, nil
}

// spamhausRefusal reads why Spamhaus answered rspamd with a refusal instead
// of a listing. rspamd adds these rules with no score, for example
// RBL_SPAMHAUS_BLOCKED_OPENRESOLVER for 127.255.255.254 and
// DBL_BLOCKED for a query over the free limit.
func spamhausRefusal(a answer) string {
	why := ""
	for name := range a.Symbols {
		if !strings.Contains(name, "SPAMHAUS") && !strings.HasPrefix(name, "DBL_") {
			continue
		}
		switch {
		case strings.HasSuffix(name, "_BLOCKED_OPENRESOLVER"):
			return relay.ListOpenResolver
		case strings.HasSuffix(name, "_BLOCKED"):
			why = relay.ListOverLimit
		}
	}
	return why
}
