package mailhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Setting is one setting on the mail server that hosting needs, as
// EnsureMailChecks found or left it.
type Setting struct {
	Name string // what it does, in plain words
	OK   bool
	Note string // when not OK: what differs, and the Stalwart setting to change
}

// The expressions AliasZero writes into Stalwart's settings. Each is an
// if/then list with an else, the shape of every expression in Stalwart's
// management schema.
const (
	// Stalwart 1.4's own default for SenderAuth dmarcVerify checks DMARC on
	// port 25 but only records the result: mail that fails under a
	// domain's p=reject is still delivered to the Inbox.
	dmarcDefault = `{"match":{"0":{"if":"local_port == 25","then":"relaxed"}},"else":"disable"}`
	// strict makes Stalwart refuse such mail at DATA with "550 5.7.1 Email
	// rejected per DMARC policy", which is what p=reject asks of a receiver
	// (RFC 7489 section 6.3). Signed-in mail on 465 and 587 isn't checked, as
	// before: it comes from mail apps on any network.
	dmarcStrict = `{"match":{"0":{"if":"local_port == 25","then":"strict"}},"else":"disable"}`

	// The DATA stage runs no script by default.
	dataScriptDefault = `{"match":{},"else":"false"}`
	dataScriptOurs    = `{"match":{"0":{"if":"!is_empty(authenticated_as)","then":"'` + fromCheckName + `'"}},"else":"false"}`
)

// quarantineTag is the spam filter tag Stalwart adds to mail that fails
// DMARC when the sender's domain has p=quarantine. Stalwart's strict DMARC
// mode refuses only p=reject failures, so AliasZero gives this tag the
// spam score itself: the mail is then filed in the mailbox's Junk folder,
// which is what p=quarantine asks for (RFC 7489 section 6.3).
const quarantineTag = "DMARC_POLICY_QUARANTINE"

// fromCheckName is the system Sieve script AliasZero runs on mail sent by a
// signed-in mailbox. Stalwart checks that the envelope sender belongs to the
// signed-in account (MtaStageAuth mustMatchSender) but not the header From,
// and it DKIM-signs with the envelope sender's domain and delivers local
// mail without a DMARC check. So without this a customer could send mail
// From another customer's address to that customer's mailboxes.
const fromCheckName = "aliaszero-from-check"

// fromCheckScript refuses signed-in mail unless it has exactly one From
// address (RFC 5322 section 3.6.2 allows more only with a Sender, and RFC
// 7489 section 6.6.1 lets receivers refuse such mail) and that address is
// on the envelope sender's domain, the domain Stalwart signs for. Within a
// domain any address may be used, so the relay's reply+ addresses and its
// support@ and founder@ replies work through a mailbox on the same domain.
const fromCheckScript = `require ["variables", "envelope", "reject", "relational", "comparator-i;ascii-numeric"];
set "domain" "";
if envelope :domain :matches "from" "*" { set "domain" "${1}"; }
if anyof (string :is "${domain}" "",
          address :count "ne" :comparator "i;ascii-numeric" "from" "1",
          not address :domain :comparator "i;ascii-casemap" :is "from" "${domain}") {
    reject "550 5.7.1 The From address must be on the domain of the address you signed in with.";
    stop;
}
`

// sameJSON reports whether two JSON texts hold the same value.
func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xb, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return bytes.Equal(xb, yb)
}

// singleton reads one of Stalwart's one-of-a-kind settings objects, which
// all have the id "singleton".
func (s *Stalwart) singleton(ctx context.Context, object string, out any) error {
	var r struct {
		List []json.RawMessage `json:"list"`
	}
	if err := s.call(ctx, object+"/get", map[string]any{"ids": []string{"singleton"}}, &r); err != nil {
		return err
	}
	if len(r.List) != 1 {
		return fmt.Errorf("stalwart: %s not found", object)
	}
	return json.Unmarshal(r.List[0], out)
}

// update runs <object>/set with one update.
func (s *Stalwart) update(ctx context.Context, object, id string, patch map[string]any) error {
	var u struct {
		Updated    map[string]any      `json:"updated"`
		NotUpdated map[string]setError `json:"notUpdated"`
	}
	if err := s.call(ctx, object+"/set", map[string]any{"update": map[string]any{id: patch}}, &u); err != nil {
		return err
	}
	if e, ok := u.NotUpdated[id]; ok {
		return fmt.Errorf("stalwart: %s not updated: %w", object, e)
	}
	if _, ok := u.Updated[id]; !ok {
		return fmt.Errorf("stalwart: %s update gave no answer", object)
	}
	return nil
}

func (s *Stalwart) reload(ctx context.Context) error {
	_, err := s.create(ctx, "x:Action", map[string]any{"@type": "ReloadSettings"})
	return err
}

// EnsureMailChecks implements Backend. It turns on three checks that
// Stalwart 1.4 leaves off by default, each through its JMAP management API
// and each written only when missing, so running it again changes nothing:
//
//   - mail from outside that fails DMARC under the sender domain's p=reject
//     is refused (SenderAuth dmarcVerify strict on port 25),
//   - such mail under p=quarantine is filed in Junk (the spam filter's
//     DMARC_POLICY_QUARANTINE tag scores as spam),
//   - signed-in mail must be From an address on the envelope sender's
//     domain (a system Sieve script at the DATA stage).
//
// A setting the operator has changed by hand is left alone and reported as
// not in place, with the setting to change. Stalwart is told to reload once
// if anything was written.
func (s *Stalwart) EnsureMailChecks(ctx context.Context) ([]Setting, error) {
	changed := false
	var out []Setting
	for _, f := range []func(context.Context) (Setting, bool, error){s.ensureDMARC, s.ensureQuarantine, s.ensureFromCheck} {
		st, c, err := f(ctx)
		if err != nil {
			return nil, err
		}
		changed = changed || c
		out = append(out, st)
	}
	if changed {
		if err := s.reload(ctx); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Stalwart) ensureDMARC(ctx context.Context) (Setting, bool, error) {
	st := Setting{Name: "Refuses mail from outside that fails DMARC when the sender's domain asks for reject"}
	var sa struct {
		DMARC json.RawMessage `json:"dmarcVerify"`
	}
	if err := s.singleton(ctx, "x:SenderAuth", &sa); err != nil {
		return st, false, err
	}
	switch {
	case sameJSON(sa.DMARC, []byte(dmarcStrict)):
		st.OK = true
		return st, false, nil
	case sameJSON(sa.DMARC, []byte(dmarcDefault)):
		if err := s.update(ctx, "x:SenderAuth", "singleton", map[string]any{"dmarcVerify": json.RawMessage(dmarcStrict)}); err != nil {
			return st, false, err
		}
		st.OK = true
		return st, true, nil
	}
	st.Note = "Stalwart's DMARC check (SenderAuth, dmarcVerify) was changed by hand, so AliasZero left it alone. Set it to strict for mail on port 25."
	return st, false, nil
}

type spamTag struct {
	ID    string   `json:"id"`
	Type  string   `json:"@type"`
	Tag   string   `json:"tag"`
	Score *float64 `json:"score"`
}

func (s *Stalwart) ensureQuarantine(ctx context.Context) (Setting, bool, error) {
	st := Setting{Name: "Files mail from outside in Junk when it fails DMARC and the sender's domain asks for quarantine"}
	var ss struct {
		Enable    bool    `json:"enable"`
		ScoreSpam float64 `json:"scoreSpam"`
	}
	if err := s.singleton(ctx, "x:SpamSettings", &ss); err != nil {
		return st, false, err
	}
	if !ss.Enable || ss.ScoreSpam <= 0 {
		st.Note = "Stalwart's spam filter is off (SpamSettings, enable and scoreSpam), so such mail reaches the Inbox. Turn it on."
		return st, false, nil
	}
	var r struct {
		List []spamTag `json:"list"`
	}
	if err := s.call(ctx, "x:SpamTag/get", map[string]any{"ids": nil}, &r); err != nil {
		return st, false, err
	}
	for _, t := range r.List {
		if t.Tag != quarantineTag {
			continue
		}
		switch {
		case t.Type == "Reject" || t.Type == "Discard":
			st.OK = true // the operator chose something stricter
			return st, false, nil
		case t.Type == "Score" && t.Score != nil && *t.Score >= ss.ScoreSpam:
			st.OK = true
			return st, false, nil
		case t.Type == "Score":
			if err := s.update(ctx, "x:SpamTag", t.ID, map[string]any{"score": ss.ScoreSpam}); err != nil {
				return st, false, err
			}
			st.OK = true
			return st, true, nil
		}
	}
	if _, err := s.create(ctx, "x:SpamTag", map[string]any{"@type": "Score", "tag": quarantineTag, "score": ss.ScoreSpam}); err != nil {
		return st, false, err
	}
	st.OK = true
	return st, true, nil
}

func (s *Stalwart) ensureFromCheck(ctx context.Context) (Setting, bool, error) {
	st := Setting{Name: "Refuses mail sent by a mailbox when its From is on another domain"}
	var r struct {
		List []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			IsActive bool   `json:"isActive"`
			Contents string `json:"contents"`
		} `json:"list"`
	}
	if err := s.call(ctx, "x:SieveSystemScript/get", map[string]any{"ids": nil}, &r); err != nil {
		return st, false, err
	}
	changed, found := false, false
	for _, sc := range r.List {
		if sc.Name != fromCheckName {
			continue
		}
		found = true
		if !sc.IsActive || sc.Contents != fromCheckScript {
			if err := s.update(ctx, "x:SieveSystemScript", sc.ID, map[string]any{"isActive": true, "contents": fromCheckScript}); err != nil {
				return st, false, err
			}
			changed = true
		}
		break
	}
	if !found {
		id, err := s.create(ctx, "x:SieveSystemScript", map[string]any{"name": fromCheckName, "contents": fromCheckScript})
		if err != nil {
			return st, false, err
		}
		// Stalwart makes a new system script inactive.
		if err := s.update(ctx, "x:SieveSystemScript", id, map[string]any{"isActive": true}); err != nil {
			return st, false, err
		}
		changed = true
	}
	var data struct {
		Script json.RawMessage `json:"script"`
	}
	if err := s.singleton(ctx, "x:MtaStageData", &data); err != nil {
		return st, changed, err
	}
	switch {
	case sameJSON(data.Script, []byte(dataScriptOurs)):
		st.OK = true
	case sameJSON(data.Script, []byte(dataScriptDefault)):
		if err := s.update(ctx, "x:MtaStageData", "singleton", map[string]any{"script": json.RawMessage(dataScriptOurs)}); err != nil {
			return st, changed, err
		}
		st.OK, changed = true, true
	default:
		st.Note = "Stalwart already runs a script of its own on incoming mail (MtaStageData, script), so AliasZero left it alone. Run the " + fromCheckName + " system script for signed-in mail from that script."
	}
	return st, changed, nil
}

// throttleSpec is one throttle AliasZero owns, found by its description.
type throttleSpec struct {
	object string // x:MtaInboundThrottle or x:MtaOutboundThrottle
	name   string
	key    []string
	match  string
	count  int
}

// The automatic-mail throttles cover what a mailbox's own Sieve script
// sends: redirect, notify and vacation. Stalwart queues that mail itself,
// with no signed-in session, so the signed-in throttle never sees it.
const (
	autoLimitName = "AliasZero: automatic mail each mailbox may send per hour"
	// Redirect and notify go out with the mailbox's address as envelope
	// sender, so they are counted for each sender address.
	autoLimitMatch = "source == 'autogenerated' && is_local_domain(sender_domain)"
	autoReplyName  = "AliasZero: automatic replies with no return address the server may send per hour"
	// Vacation replies go out with an empty return path (RFC 3834 section
	// 3.3), which no per-mailbox key can tell apart, so they share one
	// count for the whole server.
	autoReplyMatch = "source == 'autogenerated' && is_empty(sender)"
	// autoReplyFactor sets the shared count at this many times one
	// mailbox's hourly limit. A vacation reply goes to each sender at most
	// once a day, so real use stays far below it, while a flood of replies
	// to addresses an outsider chose waits in the queue.
	autoReplyFactor = 5
)

func sendLimits(perHour int) []throttleSpec {
	return []throttleSpec{
		{"x:MtaInboundThrottle", sendLimitName, []string{"authenticatedAs"}, sendLimitMatch, perHour},
		{"x:MtaOutboundThrottle", autoLimitName, []string{"sender"}, autoLimitMatch, perHour},
		{"x:MtaOutboundThrottle", autoReplyName, nil, autoReplyMatch, perHour * autoReplyFactor},
	}
}

func (t throttle) matches(w throttleSpec) bool {
	if !t.Enable || len(t.Key) != len(w.key) || len(t.Match.Match) != 0 || t.Match.Else != w.match ||
		t.Rate.Count != w.count || t.Rate.Period != time.Hour.Milliseconds() {
		return false
	}
	for _, k := range w.key {
		if !t.Key[k] {
			return false
		}
	}
	return true
}

// ensureThrottle writes one throttle when it is missing or different and
// reports whether it wrote.
func (s *Stalwart) ensureThrottle(ctx context.Context, w throttleSpec) (bool, error) {
	var r struct {
		List []throttle `json:"list"`
	}
	if err := s.call(ctx, w.object+"/get", map[string]any{"ids": nil}, &r); err != nil {
		return false, err
	}
	key := map[string]bool{}
	for _, k := range w.key {
		key[k] = true
	}
	want := map[string]any{
		"enable":      true,
		"description": w.name,
		"key":         key,
		"match":       map[string]any{"match": map[string]any{}, "else": w.match},
		"rate":        map[string]any{"count": w.count, "period": time.Hour.Milliseconds()},
	}
	for _, t := range r.List {
		if t.Description != w.name {
			continue
		}
		if t.matches(w) {
			return false, nil
		}
		return true, s.update(ctx, w.object, t.ID, want)
	}
	if _, err := s.create(ctx, w.object, want); err != nil {
		return false, err
	}
	return true, nil
}

var errLimit = errors.New("stalwart: the sending limit must be at least 1 a hour")
