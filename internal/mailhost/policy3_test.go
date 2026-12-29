package mailhost

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// A customer's own Sieve script could rewrite the From line with editheader,
// or build a new message with its own From through enclose or replace
// (RFC 5293, RFC 5703), and then redirect it to another customer. That mail
// is queued by Stalwart itself, so the From check on signed-in mail never
// sees it. EnsureMailChecks turns those three extensions off for user
// scripts and keeps whatever else the operator turned off.
func TestUserSieveScriptsCannotRewriteHeaders(t *testing.T) {
	f := stalwartDefaults()
	f.objs["x:SieveUserInterpreter"]["singleton"]["disableCapabilities"] = map[string]any{"fileinto": true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x"}
	ctx := context.Background()
	got, err := s.EnsureMailChecks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, st := range got {
		if st.Name == sieveLimitName {
			found = true
			if !st.OK {
				t.Fatalf("not in place: %+v", st)
			}
		}
	}
	if !found {
		t.Fatalf("no Sieve setting reported: %+v", got)
	}
	dc, _ := f.objs["x:SieveUserInterpreter"]["singleton"]["disableCapabilities"].(map[string]any)
	for _, ext := range []string{"editheader", "enclose", "replace", "fileinto"} {
		if dc[ext] != true {
			t.Fatalf("%s not turned off (or the operator's own entry dropped): %v", ext, dc)
		}
	}
	writes := f.writes()
	if _, err := s.EnsureMailChecks(ctx); err != nil {
		t.Fatal(err)
	}
	if f.writes() != writes {
		t.Fatalf("a second run wrote again: %v", f.calls)
	}
}

// fromCheckKey is the regular expression the From check's script tests the
// From and Sender lines with, for mail signed in on domain.
func fromCheckKey(domain string) *regexp.Regexp {
	return regexp.MustCompile(strings.Replace(displayNamePattern, "${qd}", regexp.QuoteMeta(domain), 1))
}

// The From check compared only the address, so a display name holding
// another customer's address ("support@carolco.test" <me@mine.test>, the
// same as an encoded word or unquoted, or in a comment), and a Sender line
// with another customer's address, went through. The display name may hold
// the sender's own address and any text with an @ that isn't a domain.
func TestFromCheckRefusesDisplayNameAndSenderSpoofs(t *testing.T) {
	re := fromCheckKey("carol-shop.test")
	// Values as Stalwart's Sieve header test sees them: unfolded, with
	// encoded words decoded (RFC 5228 section 2.7.2).
	for _, v := range []string{
		"support@carol-shop.test",
		"<support@carol-shop.test>",
		`"support@carol-shop.test" <support@carol-shop.test>`,
		`"SUPPORT@CAROL-SHOP.TEST" <support@carol-shop.test>`,
		`"Bob@Home" <bob@carol-shop.test>`,
		`"Team @ Carol" <team@carol-shop.test>`,
		`"Zoë Müller" <zoe@carol-shop.test>`,
		"reply+tok@carol-shop.test",
		`Carol Shop <support@carol-shop.test>`,
	} {
		if !re.MatchString(v) {
			t.Errorf("own value refused: %q", v)
		}
	}
	for _, v := range []string{
		`"support@carolco.test" <support@carol-shop.test>`,
		`support@carolco.test <support@carol-shop.test>`,
		`support@carol-shop.test (support@carolco.test)`,
		`"x@carol-shop.test@carolco.test" <support@carol-shop.test>`,
		`"x@@carolco.test" <support@carol-shop.test>`,
		`"support@carol-shop.test.evil.test" <support@carol-shop.test>`,
		`"support@sub.carol-shop.test" <support@carol-shop.test>`,
		"\"support@carolco\uff0etest\" <support@carol-shop.test>", // fullwidth full stop
		"\"support\uff20carolco.test\" <support@carol-shop.test>", // fullwidth at sign
		"\"support@carolco\u3002test\" <support@carol-shop.test>", // ideographic full stop (UTS 46 maps it to a dot)
		"\"support@carolc\u043e.test\" <support@carol-shop.test>", // Cyrillic o
		"support@carolco.test",
	} {
		if re.MatchString(v) {
			t.Errorf("spoof passed: %q", v)
		}
	}
	// The script tests both lines with the key, and checks the Sender
	// address the way it checks From.
	for _, want := range []string{
		`not header :regex "from" "` + sieveQuote(displayNamePattern) + `"`,
		`not header :regex "sender" "` + sieveQuote(displayNamePattern) + `"`,
		`address :count "gt" :comparator "i;ascii-numeric" "sender" "1"`,
		`not address :domain :comparator "i;ascii-casemap" :is "sender" "${domain}"`,
		`set :quoteregex "qd" "${domain}";`,
	} {
		if !strings.Contains(fromCheckScript, want) {
			t.Errorf("From check script lacks %s", want)
		}
	}
}

// One signed-in message could carry a hundred recipients and count as one
// send, so an hourly limit of 20 let a mailbox reach 2,000 addresses. The
// limit now counts recipients: the throttle is checked at RCPT TO because
// its condition names rcpt, still keyed on the signed-in account. A server
// set up by an earlier version has the throttle under its old name; it is
// updated in place, not doubled.
func TestSendLimitCountsRecipients(t *testing.T) {
	old := map[string]any{"enable": true, "description": "AliasZero: messages each mailbox may send per hour",
		"key":   map[string]any{"authenticatedAs": true},
		"match": map[string]any{"match": map[string]any{}, "else": "!is_empty(authenticated_as)"},
		"rate":  map[string]any{"count": 20, "period": 3600000}}
	f := &fakeJMAP{objs: map[string]map[string]map[string]any{"x:MtaInboundThrottle": {"old": old}}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x"}
	if err := s.EnsureSendLimit(context.Background(), 20); err != nil {
		t.Fatal(err)
	}
	if len(f.objs["x:MtaInboundThrottle"]) != 1 {
		t.Fatalf("the old throttle was kept beside the new one: %v", f.objs["x:MtaInboundThrottle"])
	}
	id, th := f.named("x:MtaInboundThrottle", sendLimitName)
	if id != "old" {
		t.Fatalf("not updated in place: %v", f.objs["x:MtaInboundThrottle"])
	}
	b, _ := json.Marshal(th)
	want := `{"description":"AliasZero: recipients each mailbox may send to per hour","enable":true,"key":{"authenticatedAs":true},"match":{"else":"!is_empty(authenticated_as) \u0026\u0026 !is_empty(rcpt)","match":{}},"rate":{"count":20,"period":3600000}}`
	if string(b) != want {
		t.Fatalf("throttle\n got %s\nwant %s", b, want)
	}
}

// Anyone can pick the envelope sender of a message to a mailbox with an
// automatic reply, so a vacation script answers addresses an outsider
// chose. Those replies have no return address and share one count for the
// whole server. They now also count for each receiving domain, so one
// domain can't be flooded with the whole server's share.
func TestVacationRepliesAlsoCountForEachReceivingDomain(t *testing.T) {
	f := &fakeJMAP{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x"}
	if err := s.EnsureSendLimit(context.Background(), 20); err != nil {
		t.Fatal(err)
	}
	_, th := f.named("x:MtaOutboundThrottle", autoReplyDomainName)
	b, _ := json.Marshal(th)
	want := `{"description":"AliasZero: automatic replies with no return address each receiving domain may get per hour","enable":true,"key":{"rcptDomain":true},"match":{"else":"source == 'autogenerated' \u0026\u0026 is_empty(sender)","match":{}},"rate":{"count":20,"period":3600000}}`
	if string(b) != want {
		t.Fatalf("throttle\n got %s\nwant %s", b, want)
	}
	if _, shared := f.named("x:MtaOutboundThrottle", autoReplyName); shared == nil {
		t.Fatal("the server-wide count was dropped")
	}
}

// The relay names the customer in the display name of each forward it
// sends ("customer@example.org via Support" <reply+...@relay.example>),
// so when it sends through a Stalwart mailbox (ALIASZERO_SMTP_USERNAME)
// that mailbox runs a From check without the display name test: the
// relay labels senders itself. Every other signed-in login gets the full
// check. A login that can't be written safely into Stalwart's expression
// gets no exemption.
func TestTheRelaysOwnMailboxKeepsItsForwardDisplayNames(t *testing.T) {
	f := stalwartDefaults()
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x", RelayLogin: "Relay@Relay.example"}
	ctx := context.Background()
	got, err := s.EnsureMailChecks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range got {
		if !st.OK {
			t.Fatalf("not in place: %+v", st)
		}
	}
	scripts := map[string]string{}
	for _, o := range f.objs["x:SieveSystemScript"] {
		if o["isActive"] == true {
			scripts[o["name"].(string)], _ = o["contents"].(string)
		}
	}
	if !strings.Contains(scripts[fromCheckName], "header :regex") || scripts[fromCheckRelayName] == "" || strings.Contains(scripts[fromCheckRelayName], "header :regex") {
		t.Fatalf("scripts: %v", scripts)
	}
	if !strings.Contains(scripts[fromCheckRelayName], `not address :domain :comparator "i;ascii-casemap" :is "from" "${domain}"`) {
		t.Fatal("the relay's script lost the From address check")
	}
	b, _ := json.Marshal(f.objs["x:MtaStageData"]["singleton"]["script"])
	want := `{"else":"false","match":{"0":{"if":"authenticated_as == 'relay@relay.example'","then":"'aliaszero-from-check-relay'"},"1":{"if":"!is_empty(authenticated_as)","then":"'aliaszero-from-check'"}}}`
	if !sameJSON(b, []byte(want)) {
		t.Fatalf("DATA stage script\n got %s\nwant %s", b, want)
	}
	// Run again: nothing to write. Then without a relay login, and with
	// one that can't be quoted: the plain route is written back.
	writes := f.writes()
	if _, err := s.EnsureMailChecks(ctx); err != nil || f.writes() != writes {
		t.Fatalf("a second run wrote again: %v %v", err, f.calls)
	}
	for _, login := range []string{"", "x'||true||'@relay.example"} {
		s.RelayLogin = login
		if _, err := s.EnsureMailChecks(ctx); err != nil {
			t.Fatal(err)
		}
		b, _ = json.Marshal(f.objs["x:MtaStageData"]["singleton"]["script"])
		if !sameJSON(b, []byte(dataScriptOurs)) {
			t.Fatalf("login %q: DATA stage script %s", login, b)
		}
	}
}
