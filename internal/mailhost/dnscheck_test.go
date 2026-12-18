package mailhost

import (
	"context"
	"net"
	"net/url"
	"strings"
	"testing"
)

func dmarcFor(t *testing.T, v ...string) Check {
	t.Helper()
	dns := &fakeDNS{txt: map[string][]string{"_dmarc.example.test": v}, mx: map[string][]*net.MX{}}
	return checkDMARC(context.Background(), dns, Record{Name: "_dmarc.example.test", Type: "TXT", Value: "v=DMARC1; p=reject"})
}

// The p= tag counts wherever it sits. p=none passes with a warning, because
// it meets the large providers' sender rules but only reports.
func TestDMARCPolicyIsReadAnywhereAndNoneWarns(t *testing.T) {
	for _, tc := range []struct {
		rec      string
		ok, warn bool
	}{
		{"v=DMARC1; p=reject", true, false},
		{"v=DMARC1; rua=mailto:d@example.test; p=quarantine", true, false},
		{"v=DMARC1;P=Reject", true, false},
		{"v=DMARC1; p=none; rua=mailto:d@example.test", true, true},
		{"v=DMARC1; p=reject; pct=50", true, true},
		{"v=DMARC1; p=reject; pct=100", true, false},
		{"v=DMARC1; p=reject; t=y", true, true},
		{"v=DMARC1; p=quarantine; t=n", true, false},
		{"v=DMARC1; rua=mailto:d@example.test", true, true},
		{"v=DMARC1; p=bogus; rua=mailto:d@example.test", true, true},
		{"v=DMARC1; rua=https://example.test/", false, false},
		{"v=DMARC1; p=bogus", false, false},
		{"v=spf1 -all; p=reject", false, false},
	} {
		c := dmarcFor(t, tc.rec)
		if c.OK != tc.ok || (c.Warn != "") != tc.warn {
			t.Errorf("%q: ok=%v warn=%q, want ok=%v warn=%v", tc.rec, c.OK, c.Warn, tc.ok, tc.warn)
		}
	}
	if c := dmarcFor(t, "v=DMARC1; p=reject", "v=DMARC1; p=none"); c.OK {
		t.Error("accepted two DMARC records")
	}
}

// The mail server must have the lowest MX preference on its own. A backup
// with a higher number passes with a warning. A host that ties or comes
// first fails, because it takes some or all of the mail.
func TestMXMustBeLowestPreference(t *testing.T) {
	ours := &net.MX{Host: "mail.example.net.", Pref: 10}
	rec := Record{Name: "example.test", Type: "MX", Value: "10 mail.example.net"}
	for _, tc := range []struct {
		name     string
		mxs      []*net.MX
		ok, warn bool
	}{
		{"alone", []*net.MX{ours}, true, false},
		{"backup", []*net.MX{ours, {Host: "backup.example.org.", Pref: 20}}, true, true},
		{"tie", []*net.MX{ours, {Host: "other.example.org.", Pref: 10}}, false, true},
		{"other first", []*net.MX{{Host: "other.example.org.", Pref: 5}, ours}, false, true},
		{"missing", []*net.MX{{Host: "other.example.org.", Pref: 10}}, false, false},
		{"trailing dot and case", []*net.MX{{Host: "MAIL.Example.NET.", Pref: 0}}, true, false},
	} {
		dns := &fakeDNS{txt: map[string][]string{}, mx: map[string][]*net.MX{"example.test": tc.mxs}}
		c := checkMX(context.Background(), dns, rec)
		if c.OK != tc.ok || (c.Warn != "") != tc.warn {
			t.Errorf("%s: ok=%v warn=%q found=%v", tc.name, c.OK, c.Warn, c.Found)
		}
	}
}

// A warning shows next to the record in the panel.
func TestPanelShowsWarnings(t *testing.T) {
	f := newPanel(t)
	base := "/c/" + f.token
	f.post(base+"/domains", url.Values{"domain": {"example.test"}})
	d, _ := f.store.Domain(context.Background(), 1, "example.test")
	f.dns.txt[VerifyName("example.test")] = []string{VerifyValue(d.VerifyToken)}
	f.dns.publish(stalwartZone)
	f.dns.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=none"}
	_, body := f.post(base+"/domains/example.test/check", nil)
	if !strings.Contains(body, "Everything is in place") || !strings.Contains(body, "only reports") {
		t.Fatalf("p=none should pass with a visible warning")
	}
}
