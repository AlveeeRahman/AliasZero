package config

import (
	"strings"
	"testing"
)

func withFounder(m map[string]string) map[string]string {
	m["ALIASZERO_ALIASES"] = "Example Support <support@example.com>; Founder <founder@example.com>"
	m["ALIASZERO_OWNERS"] = "owner@proton.example"
	m["ALIASZERO_FORWARD_TO"] = "owner@proton.example"
	return m
}

func TestNoInboxSettingKeepsOneSharedInbox(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Inboxes) != 0 || c.ForwardTo != "owner@gmail.example" {
		t.Fatalf("%+v", c)
	}
}

func TestAnInboxGivesOneAddressItsOwnMailbox(t *testing.T) {
	m := withFounder(base())
	m["ALIASZERO_ALIAS_INBOXES"] = " Founder@Example.com = Me@Outlook.example "
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Inboxes) != 1 || c.Inboxes[0].Alias != "founder@example.com" || len(c.Inboxes[0].Owners) != 1 || c.Inboxes[0].Owners[0] != "me@outlook.example" {
		t.Fatalf("%+v", c.Inboxes)
	}
	if c.ForwardTo != "owner@proton.example" || len(c.Owners) != 1 {
		t.Fatalf("the shared inbox changed: %+v", c)
	}
}

func TestEveryAddressWithAnInboxNeedsNoSharedOwners(t *testing.T) {
	m := base()
	delete(m, "ALIASZERO_OWNERS")
	m["ALIASZERO_ALIAS_INBOXES"] = "support@example.com=me@outlook.example"
	if _, err := Load(env(m)); err != nil {
		t.Fatal(err)
	}
	m["ALIASZERO_ALIASES"] = "support@example.com; founder@example.com"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_OWNERS") {
		t.Fatalf("an address without an inbox needs ALIASZERO_OWNERS, got %v", err)
	}
}

func TestBadInboxEntriesAreRefused(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"founder@example.com", "for example founder@example.com=you@mail.example"},
		{"sales@example.com=me@outlook.example", "not in ALIASZERO_ALIASES"},
		{"founder@example.com=me@outlook.example; founder@example.com=me@outlook.example", "more than once"},
		{"founder@example.com=Me <me@outlook.example>", "one plain address"},
		{"founder@example.com=me@example.com", "relay's own domain"},
		{"founder@example.com= , ", "names no mailbox"},
		// A mailbox that answers for support@ can't also answer for founder@.
		{"founder@example.com=owner@proton.example", "one group of addresses only"},
	} {
		m := withFounder(base())
		m["ALIASZERO_ALIAS_INBOXES"] = tc.value
		_, err := Load(env(m))
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "ALIASZERO_ALIAS_INBOXES") {
			t.Errorf("%q: want an error with %q, got %v", tc.value, tc.want, err)
		}
	}
}

func TestTwoInboxesMayShareOneListButNotOverlap(t *testing.T) {
	m := withFounder(base())
	m["ALIASZERO_ALIASES"] += "; Press <press@example.com>"
	m["ALIASZERO_ALIAS_INBOXES"] = "founder@example.com=me@outlook.example; press@example.com=me@outlook.example"
	if _, err := Load(env(m)); err != nil {
		t.Fatalf("the same list for two addresses is one group: %v", err)
	}
	m["ALIASZERO_ALIAS_INBOXES"] = "founder@example.com=me@outlook.example; press@example.com=me@outlook.example,pr@mail.example"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "one group of addresses only") {
		t.Fatalf("a mailbox in two different lists must be refused, got %v", err)
	}
}

func TestEachInboxCanHaveItsOwnKey(t *testing.T) {
	m := withFounder(base())
	m["ALIASZERO_ALIAS_INBOXES"] = "founder@example.com=me@outlook.example"
	m["ALIASZERO_PGP"] = "on"
	m["ALIASZERO_PGP_OWNER_KEY"] = "/etc/aliaszero/owner.asc"
	m["ALIASZERO_PGP_INBOX_KEYS"] = " Me@Outlook.example = /etc/aliaszero/outlook.asc "
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.PGPInboxKeys) != 1 || c.PGPInboxKeys["me@outlook.example"] != "/etc/aliaszero/outlook.asc" {
		t.Fatalf("%+v", c.PGPInboxKeys)
	}
	// Inbox keys alone are enough to turn PGP on.
	delete(m, "ALIASZERO_PGP_OWNER_KEY")
	if _, err := Load(env(m)); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{
		"me@outlook.example":                                  "must be a mailbox",
		"me@outlook.example=outlook.asc":                      "full path",
		"stranger@mail.example=/k.asc":                        "no address forwards to that mailbox",
		"me@outlook.example=/a.asc;me@outlook.example=/b.asc": "more than once",
		"owner@proton.example=/a.asc":                         "already ALIASZERO_PGP_OWNER_KEY",
	} {
		m := withFounder(base())
		m["ALIASZERO_ALIAS_INBOXES"] = "founder@example.com=me@outlook.example"
		m["ALIASZERO_PGP"] = "on"
		m["ALIASZERO_PGP_OWNER_KEY"] = "/etc/aliaszero/owner.asc"
		m["ALIASZERO_PGP_INBOX_KEYS"] = v
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", v, err, want)
		}
	}
}
