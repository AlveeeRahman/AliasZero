package mailhost

import (
	"context"
	"net"
	"strings"
	"testing"
)

func spfFor(t *testing.T, v ...string) Check {
	t.Helper()
	dns := &fakeDNS{txt: map[string][]string{"example.test": v, "mail.example.net": {"v=spf1 ip4:198.51.100.0/24 -all"}}, mx: map[string][]*net.MX{}}
	return checkSPF(context.Background(), dns, Record{Name: "example.test", Type: "TXT", Value: "v=spf1 mx -all"})
}

// Receivers evaluate SPF terms left to right and stop at the first match
// (RFC 7208 section 4.6.2), so an "all" that allows everyone anywhere before
// -all lets the whole internet send. Mechanisms after the first all are
// never tested (section 5.1), so a record with any is refused rather than
// read as the customer may have meant it. A range that covers every address
// allows everyone too.
func TestSPFThatAllowsEveryoneIsRefused(t *testing.T) {
	for _, tc := range []struct {
		rec  string
		ok   bool
		warn bool // a reason is shown
	}{
		{"v=spf1 mx -all", true, false},
		{"v=spf1 +mx ~all", true, false},
		{"v=spf1 mx include:mail.example.net -all", true, false},
		{"v=spf1 mx -all exp=explain.example.test", true, false},
		{"v=spf1 +all mx -all", false, true},
		{"v=spf1 all mx -all", false, true},
		{"v=spf1 ?all mx -all", false, true},
		{"v=spf1 mx +all", false, true},
		{"v=spf1 mx ?all", false, true},
		{"v=spf1 mx -all a", false, true},
		{"v=spf1 mx -all +all", false, true},
		{"v=spf1 ip4:0.0.0.0/0 mx -all", false, true},
		{"v=spf1 +ip4:1.2.3.4/0 mx -all", false, true},
		{"v=spf1 ip6:::/0 mx -all", false, true},
		{"v=spf1 ip6:2001:db8::/0 mx -all", false, true},
		{"v=spf1 -ip4:0.0.0.0/0 mx -all", true, false},
		{"v=spf1 ip4:192.0.2.0/24 mx -all", true, false},
		{"v=spf1 a -all", false, false},
	} {
		c := spfFor(t, tc.rec)
		if c.OK != tc.ok || (c.Warn != "") != tc.warn {
			t.Errorf("%q: ok=%v warn=%q, want ok=%v warn=%v", tc.rec, c.OK, c.Warn, tc.ok, tc.warn)
		}
	}
	if c := spfFor(t, "v=spf1 mx -all", "v=spf1 mx ~all"); c.OK || c.Warn == "" {
		t.Errorf("two SPF records: ok=%v warn=%q, want refused with a reason", c.OK, c.Warn)
	}
}

// A tag given twice has no defined meaning (RFC 7489 section 6.3 gives each
// tag one value), and receivers differ: Stalwart reads "p=reject; p=none" as
// no policy at all. So the panel refuses such a record and says why, rather
// than reading the first value. More than one DMARC record is refused with a
// reason too.
func TestDMARCWithARepeatedTagIsRefused(t *testing.T) {
	for _, rec := range []string{
		"v=DMARC1; p=reject; p=none",
		"v=DMARC1; p=reject; P=reject",
		"v=DMARC1; p=reject; rua=mailto:a@example.test; rua=mailto:b@example.test",
	} {
		if c := dmarcFor(t, rec); c.OK || c.Warn == "" {
			t.Errorf("%q: ok=%v warn=%q, want refused with a reason", rec, c.OK, c.Warn)
		}
	}
	if c := dmarcFor(t, "v=DMARC1; p=reject", "v=DMARC1; p=none"); c.OK || c.Warn == "" {
		t.Errorf("two DMARC records: ok=%v warn=%q, want refused with a reason", c.OK, c.Warn)
	}
	if c := dmarcFor(t, "v=DMARC1; p=bogus"); c.OK || c.Warn == "" {
		t.Errorf("unknown policy with no report address: ok=%v warn=%q, want refused with a reason", c.OK, c.Warn)
	}
}

// ValidDomain takes only names Stalwart stores as typed. Stalwart turns a
// Unicode name into its A-label and refuses a trailing dot, and the panel
// lower-cases and trims the dot first, so those can't differ. A label that
// starts xn-- but isn't valid Punycode, or has -- in its third and fourth
// places without being an A-label, is not a valid name (RFC 5890 section
// 2.3.1): Stalwart would take it as it is, but no real domain has one.
func TestValidDomainRefusesFakeALabels(t *testing.T) {
	for name, want := range map[string]bool{
		"example.test":            true,
		"xn--bcher-kva.test":      true,
		"mail.xn--bcher-kva.test": true,
		"a--b.example.test":       true,
		"xn--a.test":              false,
		"xn--.test":               false,
		"ab--cd.test":             false,
		"xn--bcher-kva.xn--zz":    false,
		"Example.test":            false,
		"example.test.":           false,
		"bücher.test":             false,
	} {
		if got := ValidDomain(name); got != want {
			t.Errorf("ValidDomain(%q) = %v, want %v", name, got, want)
		}
	}
}

// p=reject with sp=none or np=none passed with no note, and receivers
// honour sp= and np= (RFC 9989 sections 4.7 and 4.8), so mail forged From
// any subdomain, or from a subdomain that doesn't exist, was delivered. A
// subdomain policy weaker than p= now gets a note, the way p=none does,
// and the check still passes, as it does for p=none.
func TestDMARCWithAWeakerSubdomainPolicyGetsANote(t *testing.T) {
	for _, tc := range []struct {
		rec  string
		warn string // part of the note, "" for none
	}{
		{"v=DMARC1; p=reject", ""},
		{"v=DMARC1; p=reject; sp=reject; np=reject", ""},
		{"v=DMARC1; p=quarantine; sp=reject", ""},
		{"v=DMARC1; p=reject; sp=none", "sp=none"},
		{"v=DMARC1; p=reject; SP=None", "sp=none"},
		{"v=DMARC1; p=reject; sp=quarantine", "sp=quarantine"},
		{"v=DMARC1; p=reject; np=none", "np=none"},
		{"v=DMARC1; p=quarantine; np=none", "np=none"},
		{"v=DMARC1; p=reject; sp=quarantine; np=reject", "sp=quarantine"},
	} {
		c := dmarcFor(t, tc.rec)
		if !c.OK || (tc.warn == "") != (c.Warn == "") || !strings.Contains(c.Warn, tc.warn) {
			t.Errorf("%q: ok=%v warn=%q, want ok with a note containing %q", tc.rec, c.OK, c.Warn, tc.warn)
		}
	}
}
