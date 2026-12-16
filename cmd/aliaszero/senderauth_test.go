package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func authLines(host, dom string, dns fakeDNS) string {
	var out strings.Builder
	say := func(level, msg string, a ...any) { fmt.Fprintf(&out, level+" "+msg+"\n", a...) }
	senderAuthCheck(context.Background(), dom, host, dns, say)
	return out.String()
}

func TestSenderAuthChecksEachProvidersRecords(t *testing.T) {
	const key = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC1"
	for _, tc := range []struct {
		name, host string
		txt        map[string][]string
		want, not  []string
	}{
		{"cloudflare all set", "smtp.mx.cloudflare.net", map[string][]string{
			"cf-bounce._domainkey.second.example": {key},
			"cf-bounce.second.example":            {"v=spf1 include:_spf.mx.cloudflare.net ~all"},
		}, []string{"ok DKIM key for Cloudflare Email Sending found at cf-bounce._domainkey.second.example"}, []string{"WARN"}},
		{"cloudflare missing both", "smtp.mx.cloudflare.net", map[string][]string{},
			[]string{"WARN no DKIM key for Cloudflare Email Sending at cf-bounce._domainkey.second.example", "WARN no SPF record at cf-bounce.second.example, Cloudflare Email Sending needs one there"}, nil},
		{"revoked key", "smtp.mx.cloudflare.net", map[string][]string{
			"cf-bounce._domainkey.second.example": {"v=DKIM1; p="},
			"cf-bounce.second.example":            {"v=spf1 include:_spf.mx.cloudflare.net ~all"},
		}, []string{"WARN the DKIM key at cf-bounce._domainkey.second.example is revoked"}, nil},
		{"two SPF records at the domain", "smtp.mx.cloudflare.net", map[string][]string{
			"cf-bounce._domainkey.second.example": {key},
			"cf-bounce.second.example":            {"v=spf1 include:_spf.mx.cloudflare.net ~all"},
			"second.example":                      {"v=spf1 mx ~all", "v=spf1 include:spf.mail.example -all"},
		}, []string{"WARN second.example has 2 SPF records"}, nil},
		{"plus all", "smtp.mx.cloudflare.net", map[string][]string{
			"cf-bounce._domainkey.second.example": {key},
			"cf-bounce.second.example":            {"v=spf1 include:_spf.mx.cloudflare.net ~all"},
			"second.example":                      {"v=spf1 a mx +all"},
		}, []string{"WARN the SPF record at second.example ends in +all"}, nil},
		{"resend is not a known provider any more", "smtp.resend.com", map[string][]string{},
			[]string{"WARN cannot tell where smtp.resend.com keeps the DKIM key"}, nil},
		{"sendgrid second selector", "smtp.sendgrid.net", map[string][]string{
			"m1._domainkey.second.example": {key},
		}, []string{"ok DKIM key for SendGrid found at m1._domainkey.second.example"}, []string{"WARN"}},
		{"mailjet needs its include at the domain", "in-v3.mailjet.com", map[string][]string{
			"mailjet._domainkey.second.example": {key},
			"second.example":                    {"v=spf1 include:spf.mail.example ~all"},
		}, []string{"WARN the SPF record at second.example does not include spf.mailjet.com"}, nil},
		{"mailjet all set", "in-v3.mailjet.com", map[string][]string{
			"mailjet._domainkey.second.example": {key},
			"second.example":                    {"v=spf1 include:spf.mailjet.com ?all"},
		}, []string{"ok SPF at second.example includes spf.mailjet.com", "ok DKIM key for Mailjet"}, []string{"WARN"}},
		{"unknown provider", "smtp.mail.example", map[string][]string{},
			[]string{"WARN cannot tell where smtp.mail.example keeps the DKIM key for second.example"}, []string{"ok"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := authLines(tc.host, "second.example", fakeDNS{txt: tc.txt})
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(got, n) {
					t.Errorf("unexpected %q in:\n%s", n, got)
				}
			}
		})
	}
}

func TestSenderAuthOnlyWarnsWithoutDNS(t *testing.T) {
	got := authLines("smtp.mx.cloudflare.net", "second.example", fakeDNS{err: errors.New("offline")})
	if strings.Contains(got, "FAIL") || strings.Contains(got, "ok ") || !strings.Contains(got, "could not read the SPF record at cf-bounce.second.example") {
		t.Fatalf("unexpected:\n%s", got)
	}
}

func TestTheDoctorChecksSPFAndDKIMForEachDomain(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir, "ALIASZERO_SMTP_HOST=smtp.mx.cloudflare.net", "ALIASZERO_SMTP_PASSWORD=cf_test", "ALIASZERO_MORE_DOMAINS=second.example")
	var out bytes.Buffer
	doctor([]string{"--env", env}, &out, quiet, fakeDNS{txt: map[string][]string{
		"cf-bounce._domainkey.example.com": {"v=DKIM1; p=MIGf"},
		"cf-bounce.example.com":            {"v=spf1 include:_spf.mx.cloudflare.net ~all"},
	}})
	got := out.String()
	for _, w := range []string{
		"ok   DKIM key for Cloudflare Email Sending found at cf-bounce._domainkey.example.com",
		"WARN no DKIM key for Cloudflare Email Sending at cf-bounce._domainkey.second.example",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}
