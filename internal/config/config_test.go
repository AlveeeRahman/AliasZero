package config

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func base() map[string]string {
	return map[string]string{
		"ALIASZERO_SECRET":   strings.Repeat("a", 64),
		"ALIASZERO_DOMAIN":   "example.com",
		"ALIASZERO_DKIM_KEY": "/etc/aliaszero/dkim.pem",
		"ALIASZERO_SEND":     "direct",
		"ALIASZERO_ALIASES":  "Example Support <support@example.com>",
		"ALIASZERO_OWNERS":   "Owner@Gmail.example, owner@proton.example",
	}
}

func TestAGoodConfigLoadsWithDefaults(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.ForwardTo != "owner@gmail.example" || len(c.Owners) != 2 || !c.RequireDKIM || c.ReplyCc || c.ReplyPrefix != "reply+" || c.Send != "direct" || c.EHLOName != "example.com" {
		t.Fatalf("%+v", c)
	}
}

func TestBadValuesNameTheVariable(t *testing.T) {
	cases := map[string][2]string{
		"short secret":         {"ALIASZERO_SECRET", "short"},
		"alias off domain":     {"ALIASZERO_ALIASES", "support@other.example"},
		"owner on own domain":  {"ALIASZERO_OWNERS", "me@example.com"},
		"bad ehlo name":        {"ALIASZERO_EHLO_NAME", "not a name"},
		"bad socks5":           {"ALIASZERO_SOCKS5", "ftp://x:1"},
		"bad exit ip":          {"ALIASZERO_EXIT_IP", "192.0.2.7, exit.example"},
		"next key alone":       {"ALIASZERO_DKIM_KEY_NEXT", "/etc/aliaszero/dkim2.pem"},
		"next selector alone":  {"ALIASZERO_DKIM_SELECTOR_NEXT", "aliaszero2"},
		"bad dane resolver":    {"ALIASZERO_DANE_RESOLVER", "127.0.0.1"},
		"bad tlsrpt switch":    {"ALIASZERO_TLSRPT", "maybe"},
		"tlsrpt contact crlf":  {"ALIASZERO_TLSRPT_CONTACT", "a@x.example\r\nBcc: b@y.example"},
		"tlsrpt contact quote": {"ALIASZERO_TLSRPT_CONTACT", "a\"@x.example"},
		"bad dkim switch":      {"ALIASZERO_REQUIRE_DKIM", "maybe"},
		"bad unsigned to":      {"ALIASZERO_ALLOW_UNSIGNED_TO", "maybe"},
		"bad outlook switch":   {"ALIASZERO_ALLOW_OUTLOOK", "maybe"},
		"forward to two":       {"ALIASZERO_FORWARD_TO", "a@x.example, b@y.example"},
		"forward with name":    {"ALIASZERO_FORWARD_TO", "Me <me@x.example>"},
		"forward loops":        {"ALIASZERO_FORWARD_TO", "inbox@example.com"},
		"bad leak policy":      {"ALIASZERO_LEAK_POLICY", "sometimes"},
		"bad sender notice":    {"ALIASZERO_SENDER_NOTICE", "maybe"},
		"bad rate":             {"ALIASZERO_RATE_PER_HOUR", "-1"},
		"bad daily limit":      {"ALIASZERO_DAILY_SEND_LIMIT", "lots"},
		"bad outlook start":    {"ALIASZERO_OUTLOOK_START", "send"},
		"bad confirm limit":    {"ALIASZERO_CONFIRM_DAILY_LIMIT", "-1"},
		"bad relay key":        {"ALIASZERO_PGP_RELAY_KEY", "maybe"},
		"rotate too short":     {"ALIASZERO_PGP_ROTATE_DAYS", "1"},
		"rotate too long":      {"ALIASZERO_PGP_ROTATE_DAYS", "400"},
		"bad reply fallback":   {"ALIASZERO_PGP_REPLY_FALLBACK", "drop"},
		"bad encrypted":        {"ALIASZERO_ENCRYPTED_REPLIES", "keep"},
		"plain http spam url":  {"ALIASZERO_SPAM_URL", "http://rspamd.example:11333"},
		"bad spam action":      {"ALIASZERO_SPAM_ACTION", "drop"},
		"bad spam sender ip":   {"ALIASZERO_SPAM_SENDER_IP", "maybe"},
		"bad spam spamhaus":    {"ALIASZERO_SPAM_SPAMHAUS", "maybe"},
		"bad dmarc action":     {"ALIASZERO_DMARC_ACTION", "quarantine"},
		"short metrics token":  {"ALIASZERO_METRICS_TOKEN", "short"},
		"bad reply cc":         {"ALIASZERO_REPLY_CC", "maybe"},
		"bad more domains":     {"ALIASZERO_MORE_DOMAINS", "not a domain"},
		"more domains repeat":  {"ALIASZERO_MORE_DOMAINS", "Example.com"},
	}
	for name, kv := range cases {
		m := base()
		m[kv[0]] = kv[1]
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), kv[0]) {
			t.Errorf("%s: error %v should name %s", name, err, kv[0])
		}
	}
}

func TestSecurityDefaults(t *testing.T) {
	m := base()
	m["ALIASZERO_DB_PATH"] = "/var/lib/aliaszero/aliaszero.db"
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.LeakPolicy != "rewrite" || c.RatePerHour != 20 || c.DailySendLimit != 90 || c.DataKeyFile != "" || c.BackupDir != "/var/lib/aliaszero/backups" || c.BackupEvery != 24*time.Hour || c.BackupKeep != 7 || c.RecoveryPublicKey != "" || !c.SenderNotice {
		t.Fatalf("%+v", c)
	}
}

// Replies whose signature leaves out To are refused unless the owner turns
// ALIASZERO_ALLOW_UNSIGNED_TO on.
func TestUnsignedToIsOffUnlessTurnedOn(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || c.AllowUnsignedTo {
		t.Fatalf("default: %v %v", err, c.AllowUnsignedTo)
	}
	m := base()
	m["ALIASZERO_ALLOW_UNSIGNED_TO"] = "1"
	if c, err = Load(env(m)); err != nil || !c.AllowUnsignedTo {
		t.Fatalf("on: %v %v", err, c.AllowUnsignedTo)
	}
}

// Outlook replies are accepted unless the owner turns
// ALIASZERO_ALLOW_OUTLOOK off.
func TestOutlookIsOnUnlessTurnedOff(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || !c.AllowOutlook {
		t.Fatalf("default: %v %v", err, c.AllowOutlook)
	}
	for _, v := range []string{"0", "false", "no", "off"} {
		m := base()
		m["ALIASZERO_ALLOW_OUTLOOK"] = v
		if c, err = Load(env(m)); err != nil || c.AllowOutlook {
			t.Fatalf("%s: %v %v", v, err, c.AllowOutlook)
		}
	}
}

// Outlook start mail is held for the owner's confirmation unless the owner
// sets ALIASZERO_OUTLOOK_START=refuse.
func TestOutlookStartIsConfirmUnlessRefused(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || c.OutlookStart != "confirm" || c.ConfirmDailyLimit != 20 {
		t.Fatalf("default: %v %q %d", err, c.OutlookStart, c.ConfirmDailyLimit)
	}
	m := base()
	m["ALIASZERO_OUTLOOK_START"] = "Refuse"
	m["ALIASZERO_CONFIRM_DAILY_LIMIT"] = "0"
	if c, err = Load(env(m)); err != nil || c.OutlookStart != "refuse" || c.ConfirmDailyLimit != 0 {
		t.Fatalf("set: %v %q %d", err, c.OutlookStart, c.ConfirmDailyLimit)
	}
}

func TestEncryptionDefaults(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.PGPRelayKey || c.PGPRotate != 10*24*time.Hour || c.PGPReplyFallback != "plain" || c.EncryptedReplies != "refuse" {
		t.Fatalf("%+v", c)
	}
	m := base()
	m["ALIASZERO_PGP"] = "on"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_PGP_RELAY_KEY") {
		t.Fatalf("PGP on with nothing to do should name the relay key setting: %v", err)
	}
	m["ALIASZERO_PGP_RELAY_KEY"] = "on"
	if c, err := Load(env(m)); err != nil || !c.PGPRelayKey {
		t.Fatalf("relay key alone should be enough: %v", err)
	}
}

const testPin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestLineIsOffWithoutAnAbsoluteDBAndRequiresPQWhenOn(t *testing.T) {
	// Line and the pipe turn on by default only with an absolute ALIASZERO_DB_PATH,
	// see TestLineAndPipeAreOnByDefault. base() uses a relative one.
	c, err := Load(env(base()))
	if err != nil || c.Line != "off" || !c.LineRequirePQ || len(c.LinePeers) != 0 {
		t.Fatalf("default: %v %+v", err, c.Line)
	}
	m := base()
	m["ALIASZERO_LINE"] = "prefer"
	m["ALIASZERO_LINE_KEY"] = "/etc/aliaszero/line.key"
	m["ALIASZERO_LINE_PEERS"] = "example.org=" + testPin + "@line.example.org:7443"
	m["ALIASZERO_LINE_LISTEN"] = ":7443"
	c, err = Load(env(m))
	if err != nil || c.LinePeers["example.org"].Addr != "line.example.org:7443" || !c.LineRequirePQ {
		t.Fatalf("prefer: %v %+v", err, c.LinePeers)
	}
}

func TestBadLineValuesNameTheVariable(t *testing.T) {
	on := func(m map[string]string) {
		m["ALIASZERO_LINE"] = "prefer"
		m["ALIASZERO_LINE_KEY"] = "/etc/aliaszero/line.key"
		m["ALIASZERO_LINE_PEERS"] = "example.org=" + testPin
	}
	cases := map[string][2]string{
		"bad mode":     {"ALIASZERO_LINE", "always"},
		"bad pq":       {"ALIASZERO_LINE_PQ", "never"},
		"bad listen":   {"ALIASZERO_LINE_LISTEN", "7443"},
		"bad peers":    {"ALIASZERO_LINE_PEERS", "example.org=nopin"},
		"bad clients":  {"ALIASZERO_LINE_CLIENTS", "laptop"},
		"relative key": {"ALIASZERO_LINE_KEY", "line.key"},
		"no key":       {"ALIASZERO_LINE_KEY", ""},
		"no peers":     {"ALIASZERO_LINE_PEERS", ""},
		"own domain":   {"ALIASZERO_LINE_PEERS", "example.com=" + testPin},
	}
	for name, kv := range cases {
		m := base()
		on(m)
		m[kv[0]] = kv[1]
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), kv[0]) {
			t.Errorf("%s: error %v should name %s", name, err, kv[0])
		}
	}
	m := base()
	on(m)
	m["ALIASZERO_MORE_DOMAINS"] = "second.example"
	m["ALIASZERO_LINE_PEERS"] = "Second.example=" + testPin
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "second.example") {
		t.Errorf("a peer on one of this relay's other domains: %v", err)
	}
}

func TestOldSettingsFromEarlier2BuildsAreIgnored(t *testing.T) {
	m := base()
	m["ALIASZERO_EVENTS_SECRET"] = "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	m["ALIASZERO_SMTP_IDEMPOTENCY"] = "on"
	c, err := Load(env(m))
	if err != nil || len(c.Retired) != 2 {
		t.Fatalf("%v %v", c.Retired, err)
	}
}

// A 1.7 settings file, with no ALIASZERO_SEND and no DKIM key, keeps sending
// through its SMTP relay.
func TestA17SettingsFileSendsThroughTheRelay(t *testing.T) {
	m := base()
	delete(m, "ALIASZERO_SEND")
	delete(m, "ALIASZERO_DKIM_KEY")
	m["ALIASZERO_SMTP_HOST"] = "smtp.resend.com"
	m["ALIASZERO_SMTP_PORT"] = "465"
	m["ALIASZERO_SMTP_USERNAME"] = "resend"
	m["ALIASZERO_SMTP_PASSWORD"] = "re_test"
	c, err := Load(env(m))
	if err != nil || c.Send != "auto" || !c.CanRelay() || c.CanDirect() || c.SMTPHost != "smtp.resend.com" || c.SMTPPort != "465" || c.SMTPUsername != "resend" || c.SMTPRequirePQ {
		t.Fatalf("%+v %v", c, err)
	}
	m["ALIASZERO_SMTP_PQ"] = "require"
	if c, err = Load(env(m)); err != nil || !c.SMTPRequirePQ {
		t.Fatalf("pq require: %v %v", c.SMTPRequirePQ, err)
	}
	for k, v := range map[string]string{"ALIASZERO_SMTP_PORT": "x", "ALIASZERO_SMTP_PQ": "always", "ALIASZERO_SOCKS5": "10.8.0.1:1080", "ALIASZERO_SMTP_HOST": ""} {
		bad := map[string]string{}
		for a, b := range m {
			bad[a] = b
		}
		bad[k] = v
		if _, err := Load(env(bad)); err == nil || !strings.Contains(err.Error(), k) {
			t.Fatalf("%s=%q: %v", k, v, err)
		}
	}
	none := base()
	delete(none, "ALIASZERO_SEND")
	delete(none, "ALIASZERO_DKIM_KEY")
	if _, err := Load(env(none)); err == nil || !strings.Contains(err.Error(), "no way to send mail") {
		t.Fatalf("neither an SMTP relay nor a DKIM key: %v", err)
	}
	relay := map[string]string{}
	for a, b := range m {
		relay[a] = b
	}
	relay["ALIASZERO_SEND"] = "relay"
	relay["ALIASZERO_SMTP_HOST"] = ""
	if _, err := Load(env(relay)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_SMTP_HOST must be set") {
		t.Fatalf("relay with no SMTP host: %v", err)
	}
}

// With both an SMTP relay and a DKIM key, auto may use either, and the two
// explicit modes use only their own.
func TestAutoHasBothWays(t *testing.T) {
	m := base()
	delete(m, "ALIASZERO_SEND")
	m["ALIASZERO_SMTP_HOST"] = "smtp.resend.com"
	m["ALIASZERO_SOCKS5"] = "10.8.0.1:1080"
	c, err := Load(env(m))
	if err != nil || c.Send != "auto" || !c.CanRelay() || !c.CanDirect() {
		t.Fatalf("auto: %+v %v", c, err)
	}
	m["ALIASZERO_SEND"] = "direct"
	if c, err = Load(env(m)); err != nil || c.CanRelay() || !c.CanDirect() {
		t.Fatalf("direct: %v %v %v", c.CanRelay(), c.CanDirect(), err)
	}
	m["ALIASZERO_SEND"] = "relay"
	if _, err = Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_SOCKS5") {
		t.Fatalf("relay with SOCKS5: %v", err)
	}
	delete(m, "ALIASZERO_SOCKS5")
	if c, err = Load(env(m)); err != nil || !c.CanRelay() || c.CanDirect() {
		t.Fatalf("relay: %v %v %v", c.CanRelay(), c.CanDirect(), err)
	}
}

func TestDirectDelivery(t *testing.T) {
	m := base()
	delete(m, "ALIASZERO_DKIM_KEY")
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_DKIM_KEY") {
		t.Fatalf("direct without a DKIM key: %v", err)
	}
	c, err := Load(env(base()))
	if err != nil || c.Send != "direct" || c.DKIMSelector != "aliaszero" || c.DirectTLS != "verify" || c.SOCKS5 != "" || c.DANEResolver != "" {
		t.Fatalf("direct: %+v %v", c, err)
	}
	for k, v := range map[string]string{"ALIASZERO_DKIM_SELECTOR": "a b", "ALIASZERO_DIRECT_TLS": "never", "ALIASZERO_SEND": "smtp"} {
		bad := base()
		bad[k] = v
		if _, err := Load(env(bad)); err == nil || !strings.Contains(err.Error(), k) {
			t.Fatalf("%s=%s: %v", k, v, err)
		}
	}
	m = base()
	m["ALIASZERO_EHLO_NAME"] = "Mail.Example.com"
	m["ALIASZERO_SOCKS5"] = "socks5://u:p@10.8.0.1:1080"
	m["ALIASZERO_DANE_RESOLVER"] = "127.0.0.1:53"
	if c, err = Load(env(m)); err != nil || c.EHLOName != "mail.example.com" || c.SOCKS5 == "" || c.DANEResolver != "127.0.0.1:53" {
		t.Fatalf("set: %+v %v", c, err)
	}
}

func TestSOCKS5Parts(t *testing.T) {
	for in, want := range map[string]string{"10.8.0.1:1080": "10.8.0.1:1080", "socks5://10.8.0.1:1080": "10.8.0.1:1080", "socks5h://u:p@exit.example:1080": "exit.example:1080"} {
		addr, _, err := SOCKS5Parts(in)
		if err != nil || addr != want {
			t.Errorf("%s: %q %v", in, addr, err)
		}
	}
	if _, u, _ := SOCKS5Parts("socks5://u:p@h:1"); u == nil || u.Username() != "u" {
		t.Errorf("user not kept: %v", u)
	}
	for _, bad := range []string{"", "h", "http://h:1", "socks5://h", "h:port"} {
		if _, _, err := SOCKS5Parts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSpamScoringIsOffUnlessAURLIsSet(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || c.SpamURL != "" || c.SpamAction != "label" || c.SpamSenderIP || !c.SpamSpamhaus {
		t.Fatalf("default: %q %q %v %v", c.SpamURL, c.SpamAction, c.SpamSenderIP, err)
	}
	m := base()
	m["ALIASZERO_SPAM_URL"] = "http://127.0.0.1:11333/"
	m["ALIASZERO_SPAM_ACTION"] = "Reject"
	m["ALIASZERO_SPAM_SENDER_IP"] = "On"
	m["ALIASZERO_SPAM_SPAMHAUS"] = "yes"
	if c, err := Load(env(m)); err != nil || c.SpamURL != "http://127.0.0.1:11333" || c.SpamAction != "reject" || !c.SpamSenderIP || !c.SpamSpamhaus {
		t.Fatalf("set: %q %q %v", c.SpamURL, c.SpamAction, err)
	}
	m["ALIASZERO_SPAM_SPAMHAUS"] = "off"
	if c, err := Load(env(m)); err != nil || c.SpamSpamhaus {
		t.Fatalf("off: %v %v", c.SpamSpamhaus, err)
	}
}

func TestSpamhausIsOnByDefault(t *testing.T) {
	m := base()
	m["ALIASZERO_SPAM_URL"] = "http://127.0.0.1:11333"
	c, err := Load(env(m))
	if err != nil || !c.SpamSpamhaus {
		t.Fatalf("Spamhaus should be on by default: %v %v", c.SpamSpamhaus, err)
	}
}

func TestDMARCActionDefaultsToLabel(t *testing.T) {
	if c, err := Load(env(base())); err != nil || c.DMARCAction != "label" {
		t.Fatalf("default: %q %v", c.DMARCAction, err)
	}
	for _, v := range []string{"Hold", "reject", "label"} {
		m := base()
		m["ALIASZERO_DMARC_ACTION"] = v
		if c, err := Load(env(m)); err != nil || c.DMARCAction != strings.ToLower(v) {
			t.Fatalf("%s: %q %v", v, c.DMARCAction, err)
		}
	}
}

func TestMetricsAreOffUnlessATokenIsSet(t *testing.T) {
	if c, err := Load(env(base())); err != nil || c.MetricsToken != "" {
		t.Fatalf("default: %q %v", c.MetricsToken, err)
	}
	m := base()
	m["ALIASZERO_METRICS_TOKEN"] = strings.Repeat("ab", 16)
	if c, err := Load(env(m)); err != nil || c.MetricsToken != strings.Repeat("ab", 16) {
		t.Fatalf("set: %q %v", c.MetricsToken, err)
	}
	m["ALIASZERO_METRICS_TOKEN"] = strings.Repeat("ab", 16) + " x"
	if _, err := Load(env(m)); err == nil {
		t.Fatal("a token with a space was taken")
	}
}

func TestMoreDomainsShareOneInstall(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || len(c.MoreDomains) != 0 || len(c.Domains()) != 1 {
		t.Fatalf("default: %v %v", c.Domains(), err)
	}
	m := base()
	m["ALIASZERO_MORE_DOMAINS"] = " Second.Example ,third.example"
	m["ALIASZERO_ALIASES"] = "support@example.com; Help <help@second.example>"
	c, err = Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Domains(), " "); got != "example.com second.example third.example" {
		t.Fatalf("domains %q", got)
	}
	if !c.OnOurDomain("x@THIRD.example") || c.OnOurDomain("x@sub.third.example") || c.OnOurDomain("x@other.example") {
		t.Fatal("OnOurDomain")
	}
	for k, v := range map[string]string{
		"ALIASZERO_ALIASES":    "help@fourth.example",
		"ALIASZERO_OWNERS":     "me@second.example",
		"ALIASZERO_FORWARD_TO": "inbox@third.example",
	} {
		bad := map[string]string{}
		for a, b := range m {
			bad[a] = b
		}
		bad[k] = v
		if _, err := Load(env(bad)); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%s: %v", k, v, err)
		}
	}
}

func TestPipe(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || c.Pipe {
		t.Fatalf("pipe should be off by default: %v", err)
	}
	m := base()
	m["ALIASZERO_DB_PATH"] = "/var/lib/aliaszero/aliaszero.db"
	m["ALIASZERO_PIPE"] = "on"
	m["ALIASZERO_LINE_KEY"] = "/etc/aliaszero/line.key"
	// With the pipe on, Line and its listener need no peers listed.
	m["ALIASZERO_LINE"] = "prefer"
	m["ALIASZERO_LINE_LISTEN"] = ":7443"
	c, err = Load(env(m))
	if err != nil || !c.Pipe || c.PipeDir != "/var/lib/aliaszero/pipe" {
		t.Fatalf("pipe on: %v %+v", err, c.PipeDir)
	}
	cases := map[string][2]string{
		"bad mode":     {"ALIASZERO_PIPE", "yes"},
		"relative dir": {"ALIASZERO_PIPE_DIR", "pipe"},
		"bad resolver": {"ALIASZERO_PIPE_RESOLVER", "127.0.0.1"},
		"no key":       {"ALIASZERO_LINE_KEY", ""},
	}
	for name, kv := range cases {
		m := base()
		m["ALIASZERO_DB_PATH"] = "/var/lib/aliaszero/aliaszero.db"
		m["ALIASZERO_PIPE"] = "on"
		m["ALIASZERO_LINE_KEY"] = "/etc/aliaszero/line.key"
		m[kv[0]] = kv[1]
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), kv[0]) {
			t.Errorf("%s: error %v should name %s", name, err, kv[0])
		}
	}
}

func TestTrustedProxiesAreOffByDefaultAndChecked(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || len(c.TrustedProxies) != 0 {
		t.Fatalf("default: %v %v", c.TrustedProxies, err)
	}
	m := base()
	m["ALIASZERO_TRUSTED_PROXIES"] = "127.0.0.1, ::1, 10.0.0.0/8"
	c, err = Load(env(m))
	if err != nil || len(c.TrustedProxies) != 3 || c.TrustedProxies[0].String() != "127.0.0.1/32" || c.TrustedProxies[1].String() != "::1/128" {
		t.Fatalf("list: %v %v", c.TrustedProxies, err)
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "localhost", "10.0.0.0/99"} {
		m["ALIASZERO_TRUSTED_PROXIES"] = bad
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_TRUSTED_PROXIES") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// Everything that opens a listener, trusts more, or lets mail through with
// fewer checks must stay off unless the operator sets it. This guards the
// defaults against a later change.
func TestRiskySettingsAreOffByDefault(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]bool{
		"HTTP listens on loopback":           strings.HasPrefix(c.Listen, "127.0.0.1:"),
		"no Line listener":                   c.LineListen == "",
		"Line off":                           c.Line == "off",
		"owner pipe off":                     !c.Pipe,
		"no metrics":                         c.MetricsToken == "",
		"no trusted proxies":                 len(c.TrustedProxies) == 0,
		"owner replies need DKIM":            c.RequireDKIM,
		"unsigned To not allowed":            !c.AllowUnsignedTo,
		"certificates checked":               c.DirectTLS == "verify",
		"Line needs post-quantum":            c.LineRequirePQ,
		"Line falls back only to protected":  !c.LineFallbackAny,
		"encrypted replies refused":          c.EncryptedReplies == "refuse",
		"private addresses rewritten":        c.LeakPolicy == "rewrite",
		"sender IP not sent to a spam check": !c.SpamSenderIP,
	}
	for name, ok := range checks {
		if !ok {
			t.Errorf("default changed: %s", name)
		}
	}
}

// Since 2.1.0 Line and the owner pipe are on unless set: mail to a domain
// that runs AliasZero goes over Line with parts A and B, all other mail
// takes the normal path.
func TestLineAndPipeAreOnByDefault(t *testing.T) {
	m := base()
	m["ALIASZERO_DB_PATH"] = "/var/lib/aliaszero/aliaszero.db"
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.Line != "prefer" || !c.Pipe || !c.LineAuto || c.LineKey != "/var/lib/aliaszero/line.key" {
		t.Fatalf("Line %q Pipe %v auto %v key %q", c.Line, c.Pipe, c.LineAuto, c.LineKey)
	}
	if c.LineListen != "" {
		t.Fatalf("listening must stay a choice, got %q", c.LineListen)
	}

	m["ALIASZERO_LINE"] = "off"
	if c, err = Load(env(m)); err != nil || c.Line != "off" || c.Pipe || c.LineAuto {
		t.Fatalf("ALIASZERO_LINE=off must turn the default off: %v %+v", err, c.Line)
	}

	m = base()
	m["ALIASZERO_DB_PATH"] = "aliaszero.db"
	if c, err = Load(env(m)); err != nil || c.Line != "off" || c.Pipe || c.LineAutoOff == "" {
		t.Fatalf("a relative database path must leave Line off with a reason: %v %q %q", err, c.Line, c.LineAutoOff)
	}
}

// TLS reports (RFC 8460) are off unless the owner turns them on, and the
// contact goes into the report's JSON and mail as one plain line.
func TestTLSReportsAreOffUnlessTurnedOn(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || c.TLSRPT || c.TLSRPTContact != "" {
		t.Fatalf("default: %v %v %q", err, c.TLSRPT, c.TLSRPTContact)
	}
	for _, v := range []string{"on", "1", "true", "yes", "ON"} {
		m := base()
		m["ALIASZERO_TLSRPT"] = v
		m["ALIASZERO_TLSRPT_CONTACT"] = "mailto:postmaster@example.com"
		if c, err = Load(env(m)); err != nil || !c.TLSRPT || c.TLSRPTContact != "mailto:postmaster@example.com" {
			t.Fatalf("%s: %v %v %q", v, err, c.TLSRPT, c.TLSRPTContact)
		}
	}
}
