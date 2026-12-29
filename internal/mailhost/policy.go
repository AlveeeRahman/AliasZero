package mailhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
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

// safeLogin matches a login that can stand inside a quoted string in a
// Stalwart expression as it is. Stalwart compares authenticated_as in
// lower case, as the login was given at AUTH.
var safeLogin = regexp.MustCompile(`^[a-z0-9._+-]+@[a-z0-9.-]+$`)

// dataScript is the MtaStageData script expression AliasZero wants: the
// relay's own mailbox, when it has one that can be quoted, gets the relay
// script, and every other signed-in session the full From check.
func (s *Stalwart) dataScript() string {
	login := strings.ToLower(s.RelayLogin)
	if !safeLogin.MatchString(login) {
		return dataScriptOurs
	}
	return `{"match":{"0":{"if":"authenticated_as == '` + login + `'","then":"'` + fromCheckRelayName + `'"},"1":{"if":"!is_empty(authenticated_as)","then":"'` + fromCheckName + `'"}},"else":"false"}`
}

// dataScriptIsOurs reports whether a MtaStageData script expression is one
// AliasZero wrote: it only runs AliasZero's From check scripts.
func dataScriptIsOurs(raw []byte) bool {
	var e struct {
		Match map[string]struct {
			If   string `json:"if"`
			Then string `json:"then"`
		} `json:"match"`
		Else string `json:"else"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Else != "false" || len(e.Match) == 0 {
		return false
	}
	for _, m := range e.Match {
		if m.Then != "'"+fromCheckName+"'" && m.Then != "'"+fromCheckRelayName+"'" {
			return false
		}
	}
	return true
}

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

// fromCheckRelayName is the system script run instead for the relay's own
// mailbox (Stalwart.RelayLogin).
const fromCheckRelayName = "aliaszero-from-check-relay"

// fromCheckScript refuses signed-in mail unless it has exactly one From
// address (RFC 5322 section 3.6.2 allows more only with a Sender, and RFC
// 7489 section 6.6.1 lets receivers refuse such mail) and that address is
// on the envelope sender's domain, the domain Stalwart signs for. Within a
// domain any address may be used, so the relay's reply+ addresses and its
// support@ and founder@ replies work through a mailbox on the same domain.
// A Sender line, which mail apps show as "on behalf of", must hold one
// address on that domain too. Both lines are also tested whole, display
// name and comments included, with displayNamePattern, because mail apps
// show the display name, and a name such as "support@other.example" next
// to the mailbox's own address reads as the other address.
var fromCheckScript = fromCheck(true)

// fromCheckRelayScript is the same check without the display name test,
// for the relay's own mailbox: each forward the relay sends names the
// customer in its display name ("customer@example.org via Support"), and
// the relay labels senders itself (docs/REPLY-ROUTING.md).
var fromCheckRelayScript = fromCheck(false)

func fromCheck(names bool) string {
	var b strings.Builder
	b.WriteString(`require ["variables", "envelope", "reject", "relational", "comparator-i;ascii-numeric", "regex"];
set "domain" "";
if envelope :domain :matches "from" "*" { set "domain" "${1}"; }
set :quoteregex "qd" "${domain}";
if anyof (string :is "${domain}" "",
          address :count "ne" :comparator "i;ascii-numeric" "from" "1",
          not address :domain :comparator "i;ascii-casemap" :is "from" "${domain}",
          address :count "gt" :comparator "i;ascii-numeric" "sender" "1",
          allof (exists "sender", not address :domain :comparator "i;ascii-casemap" :is "sender" "${domain}")`)
	if names {
		b.WriteString(`,
          not header :regex "from" "` + sieveQuote(displayNamePattern) + `",
          allof (exists "sender", not header :regex "sender" "` + sieveQuote(displayNamePattern) + `")`)
	}
	b.WriteString(`) {
    reject "550 5.7.1 The From address must be on the domain of the address you signed in with.";
    stop;
}
`)
	return b.String()
}

// displayNamePattern matches a From or Sender value (as the Sieve header
// test sees it: unfolded, encoded words decoded) in which every at sign
// that is followed by a domain name is followed by the signed-in domain,
// ${qd}, which the script sets to that domain quoted for a regular
// expression. An at sign followed by a word with no dot ("Bob@Home") or by
// a space is plain text and allowed. The fullwidth and small at signs, and
// the full stops UTS 46 maps to a dot, count as an at sign and a dot,
// because mail apps show them as one. Letters and digits are matched in
// every script (\pL, \pN), so a look-alike letter from another alphabet
// is part of a different domain, not the end of the own one. The syntax is
// the common part of Rust's regex crate, which Stalwart uses, and Go's
// regexp, which the tests use.
const displayNamePattern = `^(?i)(?:` + dnNotAt + `|` + dnAt + `${qd}` + dnEnd + `|` + dnAt + dnEnd + `|` + dnAt + `[\pL\pN_-]+` + dnEnd + `)*$`

const (
	dnAt    = `[@\x{FF20}\x{FE6B}]`
	dnNotAt = `[^@\x{FF20}\x{FE6B}]`
	dnEnd   = `(?:[^\pL\pN_.\x{3002}\x{FF0E}\x{FF61}@\x{FF20}\x{FE6B}-]|$)`
)

// sieveQuote writes s as the inside of a Sieve quoted string (RFC 5228
// section 2.4.2): a backslash or a double quote gets a backslash before it.
func sieveQuote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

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
//     domain (a system Sieve script at the DATA stage),
//   - a mailbox's own filter script can't write header lines, so it can't
//     make the mail Stalwart sends for it look as if it came from another
//     customer (SieveUserInterpreter disableCapabilities).
//
// A setting the operator has changed by hand is left alone and reported as
// not in place, with the setting to change. Stalwart is told to reload once
// if anything was written.
func (s *Stalwart) EnsureMailChecks(ctx context.Context) ([]Setting, error) {
	changed := false
	var out []Setting
	for _, f := range []func(context.Context) (Setting, bool, error){s.ensureDMARC, s.ensureQuarantine, s.ensureFromCheck, s.ensureSieveLimits} {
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
	changed := false
	for _, want := range []struct{ name, contents string }{{fromCheckName, fromCheckScript}, {fromCheckRelayName, fromCheckRelayScript}} {
		c, err := s.ensureSystemScript(ctx, want.name, want.contents)
		if err != nil {
			return st, false, err
		}
		changed = changed || c
	}
	var data struct {
		Script json.RawMessage `json:"script"`
	}
	if err := s.singleton(ctx, "x:MtaStageData", &data); err != nil {
		return st, changed, err
	}
	want := s.dataScript()
	switch {
	case sameJSON(data.Script, []byte(want)):
		st.OK = true
	case sameJSON(data.Script, []byte(dataScriptDefault)) || dataScriptIsOurs(data.Script):
		if err := s.update(ctx, "x:MtaStageData", "singleton", map[string]any{"script": json.RawMessage(want)}); err != nil {
			return st, changed, err
		}
		st.OK, changed = true, true
	default:
		st.Note = "Stalwart already runs a script of its own on incoming mail (MtaStageData, script), so AliasZero left it alone. Run the " + fromCheckName + " system script for signed-in mail from that script."
	}
	return st, changed, nil
}

// ensureSystemScript makes the named system Sieve script hold contents and
// be active, and reports whether it wrote.
func (s *Stalwart) ensureSystemScript(ctx context.Context, name, contents string) (bool, error) {
	var r struct {
		List []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			IsActive bool   `json:"isActive"`
			Contents string `json:"contents"`
		} `json:"list"`
	}
	if err := s.call(ctx, "x:SieveSystemScript/get", map[string]any{"ids": nil}, &r); err != nil {
		return false, err
	}
	for _, sc := range r.List {
		if sc.Name != name {
			continue
		}
		if sc.IsActive && sc.Contents == contents {
			return false, nil
		}
		return true, s.update(ctx, "x:SieveSystemScript", sc.ID, map[string]any{"isActive": true, "contents": contents})
	}
	id, err := s.create(ctx, "x:SieveSystemScript", map[string]any{"name": name, "contents": contents})
	if err != nil {
		return false, err
	}
	// Stalwart makes a new system script inactive.
	return true, s.update(ctx, "x:SieveSystemScript", id, map[string]any{"isActive": true})
}

const sieveLimitName = "Stops a mailbox's filter rules from rewriting the From line of mail they send"

// headerExtensions are the Sieve extensions that let a script write header
// lines: editheader (RFC 5293), and enclose and replace (RFC 5703), whose
// :headers and :from arguments set the From of the message they make.
// Stalwart 1.4 allows all three in user scripts, and the mail a script
// redirects is queued by Stalwart itself, so it never passes the From check
// on signed-in mail and is delivered to local mailboxes with no DMARC check.
// Turned off, a script that needs one no longer runs (Stalwart then files
// the mail in the Inbox), and a new one is refused when it is saved.
var headerExtensions = []string{"editheader", "enclose", "replace"}

// ensureSieveLimits adds headerExtensions to the extensions user scripts
// may not use, and keeps any the operator turned off.
func (s *Stalwart) ensureSieveLimits(ctx context.Context) (Setting, bool, error) {
	st := Setting{Name: sieveLimitName}
	var ui struct {
		Disable map[string]bool `json:"disableCapabilities"`
	}
	if err := s.singleton(ctx, "x:SieveUserInterpreter", &ui); err != nil {
		return st, false, err
	}
	off := map[string]bool{}
	for k, v := range ui.Disable {
		if v {
			off[k] = true
		}
	}
	changed := false
	for _, e := range headerExtensions {
		if !off[e] {
			off[e], changed = true, true
		}
	}
	st.OK = true
	if !changed {
		return st, false, nil
	}
	if err := s.update(ctx, "x:SieveUserInterpreter", "singleton", map[string]any{"disableCapabilities": off}); err != nil {
		return st, false, err
	}
	return st, true, nil
}

// throttleSpec is one throttle AliasZero owns, found by its description.
type throttleSpec struct {
	object string // x:MtaInboundThrottle or x:MtaOutboundThrottle
	name   string
	key    []string
	match  string
	count  int
	// oldName is the description an earlier version gave the same
	// throttle. One found under it is updated in place.
	oldName string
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
	// mailbox's hourly limit. A vacation reply normally goes to each sender
	// at most once a day, so real use stays far below it, while a flood of
	// replies to addresses an outsider chose waits in the queue.
	autoReplyFactor = 5
	// The same replies also count for each receiving domain, at one
	// mailbox's hourly limit, so a flood aimed at one domain gets only that
	// share of the server's count. Stalwart has no key for the mailbox whose
	// script sent a reply with an empty return path, so it can't count them
	// per mailbox.
	autoReplyDomainName = "AliasZero: automatic replies with no return address each receiving domain may get per hour"
)

func sendLimits(perHour int) []throttleSpec {
	return []throttleSpec{
		{object: "x:MtaInboundThrottle", name: sendLimitName, key: []string{"authenticatedAs"}, match: sendLimitMatch, count: perHour, oldName: sendLimitOldName},
		{object: "x:MtaOutboundThrottle", name: autoLimitName, key: []string{"sender"}, match: autoLimitMatch, count: perHour},
		{object: "x:MtaOutboundThrottle", name: autoReplyName, match: autoReplyMatch, count: perHour * autoReplyFactor},
		{object: "x:MtaOutboundThrottle", name: autoReplyDomainName, key: []string{"rcptDomain"}, match: autoReplyMatch, count: perHour},
	}
}

func (t throttle) matches(w throttleSpec) bool {
	if !t.Enable || t.Description != w.name || len(t.Key) != len(w.key) || len(t.Match.Match) != 0 || t.Match.Else != w.match ||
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
	var found *throttle
	for i, t := range r.List {
		if t.Description == w.name || (w.oldName != "" && t.Description == w.oldName && found == nil) {
			found = &r.List[i]
		}
		if t.Description == w.name {
			break
		}
	}
	if found != nil {
		if found.matches(w) {
			return false, nil
		}
		return true, s.update(ctx, w.object, found.ID, want)
	}
	if _, err := s.create(ctx, w.object, want); err != nil {
		return false, err
	}
	return true, nil
}

var errLimit = errors.New("stalwart: the sending limit must be at least 1 a hour")
