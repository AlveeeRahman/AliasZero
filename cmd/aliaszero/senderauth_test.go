package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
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
		{"resend all set", "smtp.resend.com", map[string][]string{
			"resend._domainkey.second.example": {key},
			"send.second.example":              {"v=spf1 include:amazonses.com ~all"},
		}, []string{"ok DKIM key for Resend found at resend._domainkey.second.example", "ok SPF at send.second.example includes amazonses.com"}, []string{"WARN"}},
		{"resend missing both", "smtp.resend.com", map[string][]string{},
			[]string{"WARN no DKIM key for Resend at resend._domainkey.second.example", "WARN no SPF record at send.second.example, Resend needs one with include:_spf.forge.rmta.net or include:amazonses.com"}, nil},
		{"resend wrong include", "smtp.resend.com", map[string][]string{
			"resend._domainkey.second.example": {key},
			"send.second.example":              {"v=spf1 include:spf.mail.example ~all"},
		}, []string{"WARN the SPF record at send.second.example does not include _spf.forge.rmta.net or amazonses.com"}, nil},
		{"resend forge", "smtp.resend.com", map[string][]string{
			"resend._domainkey.second.example": {key},
			"send.second.example":              {"v=spf1 include:_spf.forge.rmta.net ~all"},
		}, []string{"ok DKIM key for Resend found at resend._domainkey.second.example", "ok SPF at send.second.example includes _spf.forge.rmta.net"}, []string{"WARN"}},
		{"revoked key", "smtp.resend.com", map[string][]string{
			"resend._domainkey.second.example": {"v=DKIM1; p="},
			"send.second.example":              {"v=spf1 include:amazonses.com ~all"},
		}, []string{"WARN the DKIM key at resend._domainkey.second.example is revoked"}, nil},
		{"two SPF records at the domain", "smtp.resend.com", map[string][]string{
			"resend._domainkey.second.example": {key},
			"send.second.example":              {"v=spf1 include:amazonses.com ~all"},
			"second.example":                   {"v=spf1 mx ~all", "v=spf1 include:spf.mail.example -all"},
		}, []string{"WARN second.example has 2 SPF records"}, nil},
		{"plus all", "smtp.resend.com", map[string][]string{
			"resend._domainkey.second.example": {key},
			"send.second.example":              {"v=spf1 include:amazonses.com ~all"},
			"second.example":                   {"v=spf1 a mx +all"},
		}, []string{"WARN the SPF record at second.example ends in +all"}, nil},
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
		{"amazon ses can't be looked up, says what to check", "email-smtp.us-east-2.amazonaws.com", map[string][]string{
			"second.example": {"v=spf1 include:spf.mail.example ~all"},
		}, []string{"note Amazon SES picks random names for the DKIM records of second.example", "note with Amazon SES, SPF for second.example", "note Amazon SES mails the bounce of a reply"}, []string{"WARN", "ok DKIM", "ok SPF"}},
		{"amazon ses, two SPF records at the domain", "email-smtp-fips.us-gov-west-1.api.aws", map[string][]string{
			"second.example": {"v=spf1 mx ~all", "v=spf1 include:spf.mail.example -all"},
		}, []string{"WARN second.example has 2 SPF records", "note Amazon SES picks random names"}, nil},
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
	got := authLines("smtp.resend.com", "second.example", fakeDNS{err: errors.New("offline")})
	if strings.Contains(got, "FAIL") || strings.Contains(got, "ok ") || !strings.Contains(got, "could not read the SPF record at send.second.example") {
		t.Fatalf("unexpected:\n%s", got)
	}
}

func TestTheDoctorChecksSPFAndDKIMForEachDomain(t *testing.T) {
	stubSMTP(t, smtpout.TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}, nil)
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir, "ALIASZERO_SMTP_HOST=smtp.resend.com", "ALIASZERO_SMTP_PASSWORD=re_test", "ALIASZERO_MORE_DOMAINS=second.example")
	var out bytes.Buffer
	doctor([]string{"--env", env}, &out, quiet, fakeDNS{txt: map[string][]string{
		"resend._domainkey.example.com": {"v=DKIM1; p=MIGf"},
		"send.example.com":              {"v=spf1 include:amazonses.com ~all"},
	}})
	got := out.String()
	for _, w := range []string{
		"ok   DKIM key for Resend found at resend._domainkey.example.com",
		"ok   SPF at send.example.com includes amazonses.com",
		"WARN no DKIM key for Resend at resend._domainkey.second.example",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}
