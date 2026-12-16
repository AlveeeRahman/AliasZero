package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
)

func TestMTASTSCommandPrintsRecordsAndPolicy(t *testing.T) {
	var out bytes.Buffer
	now := time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC)
	dns := fakeDNS{mx: []string{"mx1.example.com.", "mx2.example.com."}}
	if err := mtaSTS([]string{"--domain", "Example.com."}, &out, dns, now); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`_mta-sts.example.com     "v=STSv1; id=20270304T050607"`,
		`_smtp._tls.example.com   "v=TLSRPTv1; rua=mailto:tls-reports@example.com"`,
		"https://mta-sts.example.com/.well-known/mta-sts.txt",
		"version: STSv1\r\nmode: testing\r\nmx: mx1.example.com\r\nmx: mx2.example.com\r\nmax_age: 86400\r\n",
		`MX = "mx1.example.com,mx2.example.com"`,
		"Testing mode",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("want %q in:\n%s", want, out.String())
		}
	}
}

func TestMTASTSCommandEnforce(t *testing.T) {
	var out bytes.Buffer
	args := []string{"--domain", "example.org", "--mx", "*.mx.example.net", "--mode", "enforce", "--report", "https://reports.example.net/tlsrpt", "--id", "v2"}
	if err := mtaSTS(args, &out, fakeDNS{err: errors.New("offline")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mode: enforce\r\nmx: *.mx.example.net\r\nmax_age: 604800\r\n", "id=v2", "rua=https://reports.example.net/tlsrpt", "Enforce mode"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("want %q in:\n%s", want, out.String())
		}
	}
}

func TestMTASTSCommandRefusesBadInput(t *testing.T) {
	for _, args := range [][]string{
		{"--domain", "example.com", "--mx", "mx.example.com", "--mode", "strict"},
		{"--domain", "example.com", "--mx", "mx.example.com", "--id", "not-ok"},
		{"--domain", "example.com", "--mx", "mx.example.com", "--report", "tls@example.com"},
		{"--domain", "example.com", "--mx", "mx.example.com", "--max-age", "9000h"},
		{"--domain", "example.com"}, // no --mx and no DNS
		{"--env", "/nonexistent/env"},
	} {
		if err := mtaSTS(args, &bytes.Buffer{}, fakeDNS{err: errors.New("offline")}, time.Now()); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestDoctorChecksTheMTASTSPolicy(t *testing.T) {
	old := fetchPolicy
	t.Cleanup(func() { fetchPolicy = old })
	base := map[string][]string{
		"_mta-sts.example.com":   {"v=STSv1; id=20270101T000000"},
		"_smtp._tls.example.com": {"v=TLSRPTv1; rua=mailto:tls-reports@example.com"},
	}
	cf := []string{"route1.mx.cloudflare.net.", "route2.mx.cloudflare.net."}
	for _, tc := range []struct {
		name   string
		policy mtasts.Policy
		err    error
		txt    map[string][]string
		fail   bool
		want   string
	}{
		{name: "testing ok", policy: mtasts.Policy{Mode: "testing", MX: []string{"*.mx.cloudflare.net"}, MaxAge: time.Hour}, want: "ok   MTA-STS policy id 20270101T000000 in testing mode covers every MX"},
		{name: "enforce ok", policy: mtasts.Policy{Mode: "enforce", MX: []string{"route1.mx.cloudflare.net", "route2.mx.cloudflare.net"}, MaxAge: time.Hour}, want: "in enforce mode covers every MX"},
		{name: "enforce missing", policy: mtasts.Policy{Mode: "enforce", MX: []string{"route1.mx.cloudflare.net"}, MaxAge: time.Hour}, fail: true, want: "does not list MX route2.mx.cloudflare.net"},
		{name: "testing missing", policy: mtasts.Policy{Mode: "testing", MX: []string{"mx.example.com"}, MaxAge: time.Hour}, want: "WARN the MTA-STS policy does not list MX"},
		{name: "fetch fails", err: mtasts.ErrRedirect, want: "Senders treat this as no MTA-STS"},
		{name: "bad id", txt: map[string][]string{"_mta-sts.example.com": {"v=STSv1; id=a-b"}}, want: "WARN the MTA-STS record at _mta-sts.example.com is broken"},
		{name: "bad rua", txt: map[string][]string{"_smtp._tls.example.com": {"v=TLSRPTv1; rua=tls@example.com"}}, policy: mtasts.Policy{Mode: "testing", MX: []string{"*.mx.cloudflare.net"}, MaxAge: time.Hour}, want: "WARN the TLS-RPT record"},
	} {
		fetchPolicy = func(context.Context, string) (mtasts.Policy, error) { return tc.policy, tc.err }
		txt := map[string][]string{}
		for k, v := range base {
			txt[k] = v
		}
		for k, v := range tc.txt {
			txt[k] = v
		}
		var out bytes.Buffer
		if got := doctor([]string{"--env", writeEnv(t, t.TempDir())}, &out, quiet, fakeDNS{mx: cf, txt: txt}); got != tc.fail {
			t.Fatalf("%s: failed=%v, want %v:\n%s", tc.name, got, tc.fail, out.String())
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%s: want %q in:\n%s", tc.name, tc.want, out.String())
		}
	}
}

func TestMTASTSCommandWidensProviderMX(t *testing.T) {
	dns := fakeDNS{mx: []string{"route1.mx.example.net.", "route2.mx.example.net.", "Route3.MX.example.net."}}
	var out bytes.Buffer
	if err := mtaSTS([]string{"--domain", "example.com"}, &out, dns, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "mx: *.mx.example.net\r\nmax_age") || !strings.Contains(out.String(), `MX = "*.mx.example.net"`) {
		t.Fatalf("not widened:\n%s", out.String())
	}
	out.Reset()
	if err := mtaSTS([]string{"--domain", "example.com", "--exact-mx"}, &out, dns, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "mx: route1.mx.example.net\r\nmx: route2.mx.example.net\r\nmx: route3.mx.example.net\r\n") {
		t.Fatalf("--exact-mx widened:\n%s", out.String())
	}
}

func TestWidenMXKeepsNamesThatDoNotShareOneProviderParent(t *testing.T) {
	for _, mx := range [][]string{
		{"route1.mx.example.net"},                               // one host
		{"route1.mx.example.net", "mx.other.example.org"},       // two parents
		{"a.example.net", "b.example.net"},                      // parent too short
		{"a.mail.example.com", "b.mail.example.com"},            // inside your own domain
		{"route1.mx.example.net", "deep.route2.mx.example.net"}, // not direct children
	} {
		if got := widenMX(mx, "example.com"); strings.Join(got, ",") != strings.Join(mx, ",") {
			t.Errorf("widenMX(%q) = %q", mx, got)
		}
	}
	for _, h := range []string{"route1.mx.example.net", "route9.mx.example.net"} {
		if !mtasts.Matches(widenMX([]string{"route1.mx.example.net", "route2.mx.example.net"}, "example.com")[0], h) {
			t.Errorf("widened pattern does not cover %s", h)
		}
	}
	if mtasts.Matches("*.mx.example.net", "a.b.mx.example.net") || mtasts.Matches("*.mx.example.net", "mx.example.net") {
		t.Error("wildcard covers more than one label")
	}
}
