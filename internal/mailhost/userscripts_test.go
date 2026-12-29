package mailhost

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A script can send mail that looks as if another customer sent it when it
// has a vacation reply with :from, a redirect, or a command that rewrites
// header lines. Words inside strings and comments are not commands, and
// Sieve names are not case sensitive.
func TestSieveRiskFindsScriptsThatCanSendAsAnother(t *testing.T) {
	for script, want := range map[string]string{
		"keep;": "",
		"require \"vacation\";\nvacation :days 1 :subject \"away\" \"I am away\";":                        "",
		"require [\"vacation\"];\nvacation :days 1 :from \"support@other.test\" :subject \"x\" \"away\";": "vacation :from",
		"require \"vacation\";\nVACATION :FROM \"a@other.test\" \"away\";":                                "vacation :from",
		"require \"vacation\";\nvacation :subject \"x\" :from \"a@b\" text:\nline one\n.\n;":              "vacation :from",
		"require \"vacation\";\nvacation :subject \":from redirect\" \"away\"; # redirect :from\nkeep;":   "",
		"/* redirect \"x@y\"; */ keep;":                                 "",
		"require \"copy\";\nredirect :copy \"x@evil.test\";":            "redirects",
		"if header :contains \"subject\" \"x\" { Redirect \"a@b\"; }":   "redirects",
		"require \"editheader\";\naddheader \"From\" \"a@other.test\";": "header lines",
		"require \"editheader\";\ndeleteheader \"From\";":               "header lines",
		"require \"enclose\";\nenclose :headers [\"From: a@b\"] \"x\";": "header lines",
		"require \"replace\";\nreplace :from \"a@b\" \"x\";":            "header lines",
		"require \"vacation\";\nvacation :subject \"unterminated":       "could not be read",
		"require \"vacation\";\nvacation :subject text:\nno end":        "could not be read",
	} {
		got := sieveRisk(script)
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%q: risk %q, want %q", script, got, want)
		}
	}
	start := time.Now()
	if got := sieveRisk(strings.Repeat("vacation ", maxScriptRead/9)); got != "" || time.Since(start) > 2*time.Second {
		t.Errorf("a script of many bare vacation words: %q in %v", got, time.Since(start))
	}
	if got := sieveRisk(commentedOut("require \"vacation\";\r\nvacation :from \"a@b\" \"x\";\n\x00 */ text:\n")); got != "" {
		t.Errorf("a commented-out script still reads as a risk: %q", got)
	}
}

// Mailboxes made before the panel turned off their script rights keep
// them, and a script they saved keeps running: Dave's admin mailbox still
// sent a vacation reply From Carol's address. LockUserScripts turns the
// rights off on every mailbox of the given domains (merged with what the
// mailbox had, so nothing else changes) and makes every script that could
// send as another customer harmless without deleting it: an active one is
// turned off, and each one's text is kept as comments, because Stalwart
// lets a mailbox turn an old script on again over JMAP without the update
// right. It reports each change, and running it again changes nothing.
// Mailboxes on other domains are not touched.
func TestOldMailboxesLoseScriptRightsAndRiskyScripts(t *testing.T) {
	f := &fakeJMAP{objs: map[string]map[string]map[string]any{
		"x:Account": {
			"a1": {"@type": "User", "name": "admin", "domainId": "d1", "emailAddress": "admin@shop.test", "permissions": map[string]any{"@type": "Inherit"}},
			"a2": {"@type": "User", "name": "support", "domainId": "d1", "emailAddress": "support@shop.test",
				"permissions": map[string]any{"@type": "Merge", "enabledPermissions": map[string]any{"sievePutScript": true, "jmapEmailGet": true}, "disabledPermissions": map[string]any{"jmapEmailDelete": true}}},
			"a3": {"@type": "User", "name": "n1", "domainId": "d2", "emailAddress": "n1@co.test",
				"permissions": map[string]any{"@type": "Replace", "enabledPermissions": map[string]any{"jmapSieveScriptCreate": true, "jmapEmailGet": true}, "disabledPermissions": map[string]any{}}},
			"a4": {"@type": "User", "name": "keep", "domainId": "d1", "emailAddress": "keep@shop.test", "permissions": map[string]any{"@type": "Inherit"}},
			"o1": {"@type": "User", "name": "other", "domainId": "d9", "emailAddress": "other@else.test", "permissions": map[string]any{"@type": "Inherit"}},
			"g1": {"@type": "Group", "name": "team", "domainId": "d1", "emailAddress": "team@shop.test", "permissions": map[string]any{"@type": "Inherit"}},
		},
		"SieveScript@a1": {"s1": {"name": "vac", "blobId": "bvac", "isActive": true}, "s2": {"name": "old", "blobId": "bkeep", "isActive": false}},
		"SieveScript@a2": {"s1": {"name": "main", "blobId": "binc", "isActive": true}, "s2": {"name": "other", "blobId": "bredir", "isActive": false}},
		"SieveScript@a4": {"s1": {"name": "managed", "blobId": "bmanaged", "isActive": true}},
		"SieveScript@o1": {"s1": {"name": "vac", "blobId": "bvac", "isActive": true}},
	}, blobs: map[string]string{
		"bvac":     "require \"vacation\";\nvacation :from \"support@co.test\" \"away\";",
		"bkeep":    "keep;",
		"binc":     "require \"include\";\ninclude :personal \"other\";",
		"bredir":   "redirect \"x@evil.test\";",
		"bmanaged": "require [\"vacation\", \"relational\", \"spamtest\"];\nif not spamtest :value \"ge\" :comparator \"i;ascii-numeric\" \"5\" { vacation :mime :subject \"Away\" \"x\"; }",
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, Secret: "k"}
	changes, err := s.LockUserScripts(context.Background(), []string{"d1", "d2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		perm := f.objs["x:Account"][id]["permissions"].(map[string]any)
		off, _ := perm["disabledPermissions"].(map[string]any)
		on, _ := perm["enabledPermissions"].(map[string]any)
		for _, p := range noUserScripts {
			if off[p] != true || on[p] == true {
				t.Errorf("%s: %s still allowed: %v", id, p, perm)
			}
		}
	}
	if p := f.objs["x:Account"]["a2"]["permissions"].(map[string]any); p["@type"] != "Merge" || p["enabledPermissions"].(map[string]any)["jmapEmailGet"] != true || p["disabledPermissions"].(map[string]any)["jmapEmailDelete"] != true {
		t.Errorf("a2's other rights changed: %v", p)
	}
	if p := f.objs["x:Account"]["a3"]["permissions"].(map[string]any); p["@type"] != "Replace" || p["enabledPermissions"].(map[string]any)["jmapEmailGet"] != true {
		t.Errorf("a3's other rights changed: %v", p)
	}
	for _, id := range []string{"o1", "g1"} {
		if p := f.objs["x:Account"][id]["permissions"].(map[string]any); p["@type"] != "Inherit" || len(p) != 1 {
			t.Errorf("%s touched: %v", id, p)
		}
	}
	if f.objs["SieveScript@a1"]["s1"]["isActive"] != false {
		t.Error("a risky active script is still active")
	}
	for _, sc := range []map[string]any{f.objs["SieveScript@a1"]["s1"], f.objs["SieveScript@a2"]["s2"]} {
		body := f.blobs[sc["blobId"].(string)]
		if !strings.HasPrefix(body, "# Turned off") || sieveRisk(body) != "" || !strings.Contains(body, "# ") {
			t.Errorf("script %v not made harmless:\n%s", sc["name"], body)
		}
	}
	if f.objs["SieveScript@a1"]["s2"]["blobId"] != "bkeep" || f.objs["SieveScript@a2"]["s1"]["blobId"] != "binc" || f.objs["SieveScript@a2"]["s1"]["isActive"] != true {
		t.Error("a harmless script was changed")
	}
	if f.objs["SieveScript@a4"]["s1"]["isActive"] != true || f.objs["SieveScript@o1"]["s1"]["isActive"] != true || f.objs["SieveScript@o1"]["s1"]["blobId"] != "bvac" {
		t.Error("the out-of-office script, or another domain's script, was changed")
	}
	if len(f.objs["SieveScript@a1"]) != 2 {
		t.Error("a script was deleted")
	}
	all := strings.Join(changes, "\n")
	for _, want := range []string{"admin@shop.test", "support@shop.test", "n1@co.test", `"vac"`, `"other"`} {
		if !strings.Contains(all, want) {
			t.Errorf("changes don't name %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "other@else.test") {
		t.Errorf("changes name another domain's mailbox:\n%s", all)
	}
	w := f.writes()
	again, err := s.LockUserScripts(context.Background(), []string{"d1", "d2"})
	if err != nil || len(again) != 0 || f.writes() != w {
		t.Fatalf("second run changed %v (%v), writes %d -> %d", again, err, w, f.writes())
	}
}

// The sweep covers every domain the panel added to the mail server,
// released ones too, because their mailboxes stay there.
func TestTheScriptSweepCoversEveryDomainThePanelAdded(t *testing.T) {
	f := newPanel(t)
	readyDomain(t, f)
	ctx := context.Background()
	d, _ := f.store.Domain(ctx, 1, "example.test")
	if err := f.store.Release(ctx, d.ID, f.clock); err != nil {
		t.Fatal(err)
	}
	if _, err := f.p.LockScripts(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.be.locked, ",") != "dexample.test" {
		t.Fatalf("swept %v, want the panel's domain", f.be.locked)
	}
}

// Mailboxes made before the panel turned off their sharing rights keep
// them, and shares they made keep working: a1@d2mail.test put a folder of
// mail From support@f2co.test into support@f2co.test's mail app. The sweep
// turns the sharing rights off on every mailbox of the given domains, the
// way new mailboxes get them, and takes back every share a hosted mailbox
// made with an account on another domain (or one Stalwart no longer
// knows): folders, calendars, address books and files. A share with a
// mailbox on the same domain is the same customer's and stays. Accounts on
// domains the panel didn't add are not touched. Running it again changes
// nothing.
func TestOldMailboxesLoseSharingRightsAndSharesWithOtherCustomers(t *testing.T) {
	read := map[string]any{"mayReadItems": true}
	f := &fakeJMAP{objs: map[string]map[string]map[string]any{
		"x:Account": {
			"a1": {"@type": "User", "domainId": "d1", "emailAddress": "a1@d2mail.test", "permissions": map[string]any{"@type": "Inherit"}},
			"a2": {"@type": "User", "domainId": "d1", "emailAddress": "a2@d2mail.test",
				"permissions": map[string]any{"@type": "Merge", "enabledPermissions": map[string]any{"imapAclSet": true}, "disabledPermissions": map[string]any{}}},
			"v1": {"@type": "User", "domainId": "d2", "emailAddress": "support@f2co.test", "permissions": map[string]any{"@type": "Inherit"}},
			"o1": {"@type": "User", "domainId": "d9", "emailAddress": "op@operator.test", "permissions": map[string]any{"@type": "Inherit"}},
		},
		"Mailbox@a1": {
			"m1": {"name": "Inbox", "shareWith": nil},
			"m2": {"name": "Invoice from f2co", "shareWith": map[string]any{"v1": read, "a2": read}},
			"m3": {"name": "Gone", "shareWith": map[string]any{"zz9": read}},
		},
		"Calendar@a1":    {"c1": {"name": "Team", "shareWith": map[string]any{"o1": map[string]any{"mayReadFreeBusy": true}}}},
		"AddressBook@a2": {"b1": {"name": "People", "shareWith": map[string]any{"a1": map[string]any{"mayRead": true}}}},
		"FileNode@a2":    {"n1": {"name": "notes.txt", "shareWith": map[string]any{"v1": map[string]any{"mayRead": true}}}},
		"Mailbox@o1":     {"m1": {"name": "Operator folder", "shareWith": map[string]any{"v1": read}}},
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, Secret: "k"}
	changes, err := s.LockUserScripts(context.Background(), []string{"d1", "d2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a1", "a2", "v1"} {
		perm := f.objs["x:Account"][id]["permissions"].(map[string]any)
		off, _ := perm["disabledPermissions"].(map[string]any)
		on, _ := perm["enabledPermissions"].(map[string]any)
		for _, p := range []string{"imapAclSet", "davCalAcl", "jmapMailboxUpdate", "jmapCalendarCreate", "jmapFileNodeUpdate"} {
			if off[p] != true || on[p] == true {
				t.Errorf("%s: %s still allowed: %v", id, p, perm)
			}
		}
	}
	share := func(obj, id string) map[string]any {
		m, _ := f.objs[obj][id]["shareWith"].(map[string]any)
		return m
	}
	if m := share("Mailbox@a1", "m2"); m["v1"] != nil || m["a2"] == nil {
		t.Errorf("folder shared with another customer: %v (want only a2, same domain)", m)
	}
	if m := share("Mailbox@a1", "m3"); len(m) != 0 {
		t.Errorf("share with an account Stalwart doesn't know kept: %v", m)
	}
	if m := share("Calendar@a1", "c1"); len(m) != 0 {
		t.Errorf("calendar share kept: %v", m)
	}
	if m := share("AddressBook@a2", "b1"); m["a1"] == nil {
		t.Errorf("address book share on the same domain removed: %v", m)
	}
	if m := share("FileNode@a2", "n1"); len(m) != 0 {
		t.Errorf("file share kept: %v", m)
	}
	if m := share("Mailbox@o1", "m1"); m["v1"] == nil {
		t.Errorf("a share of an account on a domain the panel didn't add was changed: %v", m)
	}
	if p := f.objs["x:Account"]["o1"]["permissions"].(map[string]any); p["@type"] != "Inherit" || len(p) != 1 {
		t.Errorf("o1 touched: %v", p)
	}
	all := strings.Join(changes, "\n")
	for _, want := range []string{"a1@d2mail.test", `"Invoice from f2co"`, "support@f2co.test", `"Team"`, `"notes.txt"`, `"Gone"`} {
		if !strings.Contains(all, want) {
			t.Errorf("changes don't name %q:\n%s", want, all)
		}
	}
	w := f.writes()
	again, err := s.LockUserScripts(context.Background(), []string{"d1", "d2"})
	if err != nil || len(again) != 0 || f.writes() != w {
		t.Fatalf("second run changed %v (%v), writes %d -> %d", again, err, w, f.writes())
	}
}
