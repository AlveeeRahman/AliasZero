package config

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func base() map[string]string {
	return map[string]string{
		"ALIASZERO_SECRET":    strings.Repeat("a", 64),
		"ALIASZERO_DOMAIN":    "buildforpeople.dev",
		"ALIASZERO_SMTP_HOST": "smtp.resend.com",
		"ALIASZERO_ALIASES":   "BuildForPeople Support <support@buildforpeople.dev>",
		"ALIASZERO_OWNERS":    "Owner@Gmail.example, owner@proton.example",
	}
}

func TestAGoodConfigLoadsWithDefaults(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.ForwardTo != "owner@gmail.example" || len(c.Owners) != 2 || !c.RequireDKIM || c.ReplyPrefix != "reply+" || c.SMTPPort != "587" {
		t.Fatalf("%+v", c)
	}
}

func TestBadValuesNameTheVariable(t *testing.T) {
	cases := map[string][2]string{
		"short secret":        {"ALIASZERO_SECRET", "short"},
		"alias off domain":    {"ALIASZERO_ALIASES", "support@other.example"},
		"owner on own domain": {"ALIASZERO_OWNERS", "me@buildforpeople.dev"},
		"bad port":            {"ALIASZERO_SMTP_PORT", "smtp"},
		"bad dkim switch":     {"ALIASZERO_REQUIRE_DKIM", "maybe"},
		"forward to two":      {"ALIASZERO_FORWARD_TO", "a@x.example, b@y.example"},
		"forward with name":   {"ALIASZERO_FORWARD_TO", "Me <me@x.example>"},
		"forward loops":       {"ALIASZERO_FORWARD_TO", "inbox@buildforpeople.dev"},
		"bad leak policy":     {"ALIASZERO_LEAK_POLICY", "sometimes"},
		"bad sender notice":   {"ALIASZERO_SENDER_NOTICE", "maybe"},
		"bad rate":            {"ALIASZERO_RATE_PER_HOUR", "-1"},
		"bad daily limit":     {"ALIASZERO_DAILY_SEND_LIMIT", "lots"},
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
	if c.LeakPolicy != "rewrite" || c.RatePerHour != 20 || c.DailySendLimit != 500 || c.DataKeyFile != "/var/lib/aliaszero/aliaszero.key" || !c.SenderNotice {
		t.Fatalf("%+v", c)
	}
}
