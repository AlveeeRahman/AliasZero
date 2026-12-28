package mailhost

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// stalwartDefaults is what a fresh Stalwart 1.4 answers for the settings
// EnsureMailChecks looks at, read from a real server.
func stalwartDefaults() *fakeJMAP {
	raw := func(s string) any {
		var v any
		_ = json.Unmarshal([]byte(s), &v)
		return v
	}
	return &fakeJMAP{objs: map[string]map[string]map[string]any{
		"x:SenderAuth":   {"singleton": {"dmarcVerify": raw(dmarcDefault), "dkimStrict": true}},
		"x:SpamSettings": {"singleton": {"enable": true, "scoreSpam": 5.0, "scoreReject": 0.0}},
		"x:MtaStageData": {"singleton": {"script": raw(dataScriptDefault), "maxMessages": raw(`{"match":{},"else":"10"}`)}},
		"x:SpamTag":      {"other": {"@type": "Score", "tag": "OTHER_TAG", "score": 1.0}},
		"x:SieveUserInterpreter": {"singleton": {"disableCapabilities": map[string]any{}, "maxRedirects": 1.0,
			"protectedHeaders": map[string]any{"Original-Subject": true, "Original-From": true, "Received": true, "Auto-Submitted": true}}},
	}}
}

// Stalwart 1.4 delivers mail from outside that fails DMARC under the sender
// domain's p=reject or p=quarantine to the Inbox, and lets a signed-in
// mailbox send From another customer's address. EnsureMailChecks turns on
// the three settings that stop this, writes each only once, and reloads.
func TestMailChecksTurnOnDMARCJunkAndTheFromCheck(t *testing.T) {
	f := stalwartDefaults()
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x"}
	ctx := context.Background()
	got, err := s.EnsureMailChecks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("settings: %+v", got)
	}
	for _, st := range got {
		if !st.OK {
			t.Fatalf("not in place on a default server: %+v", st)
		}
	}
	b, _ := json.Marshal(f.objs["x:SenderAuth"]["singleton"]["dmarcVerify"])
	if !sameJSON(b, []byte(dmarcStrict)) {
		t.Fatalf("dmarcVerify %s", b)
	}
	var tag map[string]any
	for _, o := range f.objs["x:SpamTag"] {
		if o["tag"] == quarantineTag {
			tag = o
		}
	}
	if tag == nil || tag["@type"] != "Score" || tag["score"] != 5.0 {
		t.Fatalf("quarantine tag %v", tag)
	}
	if f.objs["x:SpamTag"]["other"]["score"] != 1.0 {
		t.Fatal("another tag was changed")
	}
	var script map[string]any
	for _, o := range f.objs["x:SieveSystemScript"] {
		if o["name"] == fromCheckName {
			script = o
		}
	}
	if script == nil || script["isActive"] != true || script["contents"] != fromCheckScript {
		t.Fatalf("From check script %v", script)
	}
	b, _ = json.Marshal(f.objs["x:MtaStageData"]["singleton"]["script"])
	if !sameJSON(b, []byte(dataScriptOurs)) {
		t.Fatalf("DATA stage script %s", b)
	}
	if f.count("x:Action/set") != 1 {
		t.Fatalf("not reloaded once: %v", f.calls)
	}
	writes := f.writes()
	if _, err := s.EnsureMailChecks(ctx); err != nil {
		t.Fatal(err)
	}
	if f.writes() != writes || f.count("x:Action/set") != 1 {
		t.Fatalf("a second run wrote again: %v", f.calls)
	}
	// A quarantine score the operator set below the spam threshold is
	// raised; a stricter choice is kept.
	for id, o := range f.objs["x:SpamTag"] {
		if o["tag"] == quarantineTag {
			f.objs["x:SpamTag"][id]["score"] = 1.0
		}
	}
	if _, err := s.EnsureMailChecks(ctx); err != nil {
		t.Fatal(err)
	}
	for _, o := range f.objs["x:SpamTag"] {
		if o["tag"] == quarantineTag && o["score"] != 5.0 {
			t.Fatalf("low quarantine score kept: %v", o)
		}
	}
}

// Settings the operator changed by hand are left alone and reported as not
// in place, with the setting to change.
func TestMailChecksLeaveHandMadeSettingsAlone(t *testing.T) {
	f := stalwartDefaults()
	own := map[string]any{"match": map[string]any{}, "else": "'operator-script'"}
	f.objs["x:MtaStageData"]["singleton"]["script"] = own
	f.objs["x:SenderAuth"]["singleton"]["dmarcVerify"] = map[string]any{"match": map[string]any{}, "else": "relaxed"}
	f.objs["x:SpamSettings"]["singleton"]["enable"] = false
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x"}
	got, err := s.EnsureMailChecks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range got {
		// The Sieve setting only adds to the operator's list, so it is
		// never left alone.
		if st.Name == sieveLimitName {
			continue
		}
		if st.OK || st.Note == "" {
			t.Fatalf("hand-made setting reported as in place: %+v", st)
		}
	}
	if f.objs["x:MtaStageData"]["singleton"]["script"].(map[string]any)["else"] != "'operator-script'" {
		t.Fatal("the operator's DATA stage script was replaced")
	}
	if f.objs["x:SenderAuth"]["singleton"]["dmarcVerify"].(map[string]any)["else"] != "relaxed" {
		t.Fatal("the operator's DMARC setting was replaced")
	}
}

// Mail a mailbox's own Sieve script sends (redirect, notify, vacation) is
// queued by Stalwart with no signed-in session, so the signed-in throttle
// never counts it and an outsider could pump mail out through a mailbox.
// EnsureSendLimit also sets outbound throttles that count it: per sender
// address for redirect and notify, and one shared count for replies with
// an empty return path.
func TestSendLimitAlsoCountsMailAMailboxsFiltersSend(t *testing.T) {
	f := &fakeJMAP{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x"}
	ctx := context.Background()
	if err := s.EnsureSendLimit(ctx, 20); err != nil {
		t.Fatal(err)
	}
	_, auto := f.named("x:MtaOutboundThrottle", autoLimitName)
	b, _ := json.Marshal(auto)
	want := `{"description":"AliasZero: automatic mail each mailbox may send per hour","enable":true,"key":{"sender":true},"match":{"else":"source == 'autogenerated' \u0026\u0026 is_local_domain(sender_domain)","match":{}},"rate":{"count":20,"period":3600000}}`
	if string(b) != want {
		t.Fatalf("automatic mail throttle\n got %s\nwant %s", b, want)
	}
	_, reply := f.named("x:MtaOutboundThrottle", autoReplyName)
	b, _ = json.Marshal(reply)
	want = `{"description":"AliasZero: automatic replies with no return address the server may send per hour","enable":true,"key":{},"match":{"else":"source == 'autogenerated' \u0026\u0026 is_empty(sender)","match":{}},"rate":{"count":100,"period":3600000}}`
	if string(b) != want {
		t.Fatalf("automatic reply throttle\n got %s\nwant %s", b, want)
	}
	if f.count("x:Action/set") != 1 {
		t.Fatalf("not reloaded once: %v", f.calls)
	}
	if err := s.EnsureSendLimit(ctx, 20); err != nil {
		t.Fatal(err)
	}
	if f.count("x:MtaOutboundThrottle/set") != 3 || f.count("x:Action/set") != 1 {
		t.Fatalf("a second run wrote again: %v", f.calls)
	}
}

// The panel turns the mail checks on before it makes a mailbox, and makes
// none when the server won't take them.
func TestNoMailboxBeforeTheMailChecksAreOn(t *testing.T) {
	f := newPanel(t)
	base := readyDomain(t, f)
	f.be.checksErr = errors.New("stalwart: down")
	pw := url.Values{"local": {"jane"}, "password": {"a-long-password"}, "password2": {"a-long-password"}}
	if code, body := f.post(base+"/domains/example.test/mailboxes", pw); code != 400 || !strings.Contains(body, "isn") {
		t.Fatalf("mailbox made with the mail checks failing: %d", code)
	}
	if len(f.be.mailboxes) != 0 {
		t.Fatal("mailbox made")
	}
	f.be.checksErr = nil
	if code, _ := f.post(base+"/domains/example.test/mailboxes", pw); code != 200 && code != 303 {
		t.Fatalf("mailbox refused with the checks on: %d", code)
	}
	if !f.be.checked || len(f.be.mailboxes) != 1 {
		t.Fatal("mailbox not made after the checks were on")
	}
}
