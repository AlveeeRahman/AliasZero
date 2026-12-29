package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// Line's fallback guard counts DANE through ALIASZERO_DANE_RESOLVER in any
// send mode, so doctor checks each resolver in it whenever it is set, also
// when mail goes through an SMTP relay, and says so once in direct mode.
func TestDoctorChecksTheDANEResolverInEveryMode(t *testing.T) {
	old := resolverProbe
	t.Cleanup(func() { resolverProbe = old })
	resolverProbe = func(_ context.Context, server string) (bool, error) {
		switch server {
		case "127.0.0.1:53":
			return true, nil
		case "127.0.0.1:5303":
			return false, nil
		}
		return false, errors.New("connection refused")
	}
	stubSMTP(t, smtpout.TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}, nil)
	for name, extra := range map[string][]string{
		"relay":  {"ALIASZERO_SMTP_HOST=smtp.example.net"},
		"direct": nil,
	} {
		extra = append(extra, "ALIASZERO_DANE_RESOLVER=127.0.0.1:53,127.0.0.1:5303,127.0.0.1:5301")
		var out bytes.Buffer
		doctor([]string{"--env", writeEnv(t, t.TempDir(), extra...)}, &out, quiet, fakeDNS{err: errors.New("offline")})
		got := out.String()
		for _, want := range []string{
			"ALIASZERO_DANE_RESOLVER: 127.0.0.1:53 checks DNSSEC",
			"ALIASZERO_DANE_RESOLVER: 127.0.0.1:5303 answers without checking DNSSEC",
			"ALIASZERO_DANE_RESOLVER: 127.0.0.1:5301 did not answer",
		} {
			if strings.Count(got, want) != 1 {
				t.Errorf("%s: %q %d times in:\n%s", name, want, strings.Count(got, want), got)
			}
		}
	}
}
