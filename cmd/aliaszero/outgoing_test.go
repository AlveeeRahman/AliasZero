package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/directsend"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// stubSMTP keeps the doctor from dialling a real SMTP relay.
func stubSMTP(t *testing.T, info smtpout.TLSInfo, err error) {
	old := probeSMTP
	t.Cleanup(func() { probeSMTP = old })
	probeSMTP = func(context.Context, smtpout.Relay) (smtpout.TLSInfo, error) { return info, err }
}

func TestDoctorShowsTheKeyExchangeToTheSMTPRelay(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra []string
		info  smtpout.TLSInfo
		err   error
		fail  bool
		want  string
	}{
		{name: "hybrid", info: smtpout.TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}, want: "ok   SMTP relay smtp.example.net: TLS 1.3, key exchange X25519MLKEM768 (post-quantum)"},
		{name: "classical", info: smtpout.TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519}, want: "no post-quantum key exchange on this hop"},
		{name: "required", extra: []string{"ALIASZERO_SMTP_PQ=require"}, info: smtpout.TLSInfo{Version: tls.VersionTLS12, Group: tls.CurveP256}, err: smtpout.ErrNotPostQuantum, fail: true, want: "mail would not go out"},
	} {
		stubSMTP(t, tc.info, tc.err)
		extra := append([]string{"ALIASZERO_SMTP_HOST=smtp.example.net"}, tc.extra...)
		var out bytes.Buffer
		if got := doctor([]string{"--env", writeEnv(t, t.TempDir(), extra...)}, &out, quiet, fakeDNS{err: errors.New("offline")}); got != tc.fail {
			t.Fatalf("%s: failed=%v, want %v:\n%s", tc.name, got, tc.fail, out.String())
		}
		if !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "port 25") {
			t.Fatalf("%s: want %q and no port 25 check in:\n%s", tc.name, tc.want, out.String())
		}
	}
}

func TestDKIMKeyCmdMakesOnceAndPrintsTheRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dkim.pem")
	var out bytes.Buffer
	if err := dkimKeyCmd([]string{"--domain", "example.com, second.example", path}, &out); err != nil {
		t.Fatal(err)
	}
	key, err := directsend.LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := directsend.Record(key)
	for _, want := range []string{"Made " + path, `aliaszero._domainkey.example.com TXT "` + rec, `aliaszero._domainkey.second.example TXT "` + rec} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in:\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := dkimKeyCmd([]string{"--selector", "s2", "--domain", "example.com", path}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "already exists, so it was kept") || !strings.Contains(out.String(), `s2._domainkey.example.com TXT "`+rec) {
		t.Fatalf("a second run should keep the key:\n%s", out.String())
	}
}

func directSetup(t *testing.T) (env, rec string) {
	t.Helper()
	dir := t.TempDir()
	makeDB(t, dir)
	keyPath := filepath.Join(dir, "dkim.pem")
	key, err := directsend.NewKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ = directsend.Record(key)
	return writeEnv(t, dir, "ALIASZERO_SEND=direct", "ALIASZERO_DKIM_KEY="+keyPath), rec
}

func stubPort25(t *testing.T, err error) *string {
	t.Helper()
	var asked string
	old := probePort25
	probePort25 = func(_ context.Context, _ func(context.Context, string, string) (net.Conn, error), host string) error {
		asked = host
		return err
	}
	t.Cleanup(func() { probePort25 = old })
	return &asked
}

func TestDoctorChecksDirectDelivery(t *testing.T) {
	env, rec := directSetup(t)
	asked := stubPort25(t, nil)
	var out bytes.Buffer
	failed := doctor([]string{"--env", env}, &out, quiet, fakeDNS{
		mx:  []string{"mx1.mail.example."},
		txt: map[string][]string{"aliaszero._domainkey.example.com": {rec}},
	})
	got := out.String()
	if failed || *asked != "mx1.mail.example" {
		t.Fatalf("failed=%v asked=%q:\n%s", failed, *asked, got)
	}
	for _, want := range []string{"ok   DKIM record at aliaszero._domainkey.example.com matches", "ok   port 25 to mx1.mail.example answers"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "SMTP relay") {
		t.Fatalf("direct mode should not probe a relay:\n%s", got)
	}
}

func TestDoctorSaysWhenDirectDeliveryCannotWork(t *testing.T) {
	env, _ := directSetup(t)
	stubPort25(t, errors.New("i/o timeout"))
	var out bytes.Buffer
	failed := doctor([]string{"--env", env}, &out, quiet, fakeDNS{
		mx:  []string{"mx1.mail.example."},
		txt: map[string][]string{"aliaszero._domainkey.example.com": {"v=DKIM1; k=rsa; p=OTHER"}},
	})
	got := out.String()
	// A closed port 25 does not stop the service: incoming mail still
	// works and replies wait in the queue.
	if failed {
		t.Fatalf("a closed port 25 should warn, not fail:\n%s", got)
	}
	for _, want := range []string{"WARN the DKIM record at aliaszero._domainkey.example.com is not the key", "WARN port 25 to mx1.mail.example did not answer"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}

// With both ways set up, auto delivers mail itself when port 25 answers and
// falls back to the SMTP relay when it does not.
func TestAutoFallsBackToTheRelayWhenPort25IsBlocked(t *testing.T) {
	dir := t.TempDir()
	cfg, err := loadConfig(writeEnv(t, dir, "ALIASZERO_SEND=auto", "ALIASZERO_SMTP_HOST=smtp.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	old := probePort25
	t.Cleanup(func() { probePort25 = old })
	dns := fakeDNS{mx: []string{"mx.mail.example."}}
	probePort25 = func(context.Context, func(context.Context, string, string) (net.Conn, error), string) error {
		return nil
	}
	if mode, why := pickSend(cfg, dns); mode != "direct" {
		t.Fatalf("port 25 open: %s (%s)", mode, why)
	}
	probePort25 = func(context.Context, func(context.Context, string, string) (net.Conn, error), string) error {
		return errors.New("connection timed out")
	}
	if mode, why := pickSend(cfg, dns); mode != "relay" || !strings.Contains(why, "mx.mail.example") {
		t.Fatalf("port 25 blocked: %s (%s)", mode, why)
	}
	if mode, _ := pickSend(cfg, fakeDNS{err: errors.New("offline")}); mode != "relay" {
		t.Fatalf("no MX: %s", mode)
	}
	cfg.Send = "direct"
	if mode, _ := pickSend(cfg, dns); mode != "direct" {
		t.Fatalf("ALIASZERO_SEND=direct always delivers itself, got %s", mode)
	}
}

// dnsWithPTR adds the address lookups the reverse-DNS checks need.
type dnsWithPTR struct {
	fakeDNS
	fakeAddr
}

// doctor checks the reverse DNS of the IP the receiving server saw, which is
// the exit server's when mail leaves through one, not only the EHLO name's.
func TestDoctorChecksTheExitServersReverseDNS(t *testing.T) {
	env, rec := directSetup(t)
	stubPort25(t, nil)
	old := seenIP
	t.Cleanup(func() { seenIP = old })
	seenIP = func(context.Context, func(context.Context, string, string) (net.Conn, error), string, string) (string, error) {
		return "198.51.100.9", nil
	}
	var out bytes.Buffer
	doctor([]string{"--env", env}, &out, quiet, dnsWithPTR{
		fakeDNS{
			mx:  []string{"mx1.mail.example."},
			txt: map[string][]string{"aliaszero._domainkey.example.com": {rec}},
		},
		fakeAddr{
			host: map[string][]string{"example.com": {"192.0.2.7"}},
			ptr: map[string][]string{
				"192.0.2.7":    {"example.com."},
				"198.51.100.9": {"vps-9.host.example."},
			},
		},
	})
	got := out.String()
	for _, want := range []string{
		"ok   reverse DNS of 192.0.2.7 names example.com",
		"WARN the reverse DNS of 198.51.100.9 (mx1.mail.example reports that mail leaves from it) names vps-9.host.example, not the EHLO name example.com",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}

// During a DKIM rotation doctor checks both records. The next key's record
// missing only holds up the switch, since mail still passes on the current
// one.
func TestDoctorChecksBothKeysDuringARotation(t *testing.T) {
	env, rec := directSetup(t)
	dir := filepath.Dir(env)
	nextPath := filepath.Join(dir, "dkim2.pem")
	next, err := directsend.NewKey(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	nextRec, _ := directsend.Record(next)
	f, err := os.OpenFile(env, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, "ALIASZERO_DKIM_KEY_NEXT=%s\nALIASZERO_DKIM_SELECTOR_NEXT=aliaszero2\n", nextPath)
	f.Close()
	stubPort25(t, nil)
	run := func(txt map[string][]string) (bool, string) {
		var out bytes.Buffer
		failed := doctor([]string{"--env", env}, &out, quiet, fakeDNS{mx: []string{"mx1.mail.example."}, txt: txt})
		return failed, out.String()
	}
	failed, got := run(map[string][]string{"aliaszero._domainkey.example.com": {rec}})
	if failed || !strings.Contains(got, "ok   DKIM record at aliaszero._domainkey.example.com matches") ||
		!strings.Contains(got, "WARN no DKIM record at aliaszero2._domainkey.example.com yet") {
		t.Fatalf("next record not published yet, failed=%v:\n%s", failed, got)
	}
	failed, got = run(map[string][]string{"aliaszero._domainkey.example.com": {rec}, "aliaszero2._domainkey.example.com": {nextRec}})
	if failed || !strings.Contains(got, "ok   DKIM record at aliaszero2._domainkey.example.com matches "+nextPath+", so the rotation can move to it") {
		t.Fatalf("both published, failed=%v:\n%s", failed, got)
	}
}

// Moving the DKIM key from RSA to Ed25519 drops ARC and fails at receivers
// that can't check Ed25519, so doctor warns about that rotation and stays
// quiet for RSA to RSA.
func TestDoctorWarnsOnRSAToEd25519Rotation(t *testing.T) {
	env, rec := directSetup(t)
	dir := filepath.Dir(env)
	_, ek, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	edPath := filepath.Join(dir, "dkim-ed.pem")
	if err := os.WriteFile(edPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	rsaPath := filepath.Join(dir, "dkim-rsa.pem")
	if _, err := directsend.NewKey(rsaPath); err != nil {
		t.Fatal(err)
	}
	stubPort25(t, nil)
	base, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	const warn = "WARN the current DKIM key is RSA but ALIASZERO_DKIM_KEY_NEXT is not"
	for next, want := range map[string]bool{edPath: true, rsaPath: false} {
		cfg := string(base) + fmt.Sprintf("ALIASZERO_DKIM_KEY_NEXT=%s\nALIASZERO_DKIM_SELECTOR_NEXT=aliaszero-202612\n", next)
		if err := os.WriteFile(env, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		doctor([]string{"--env", env}, &out, quiet, fakeDNS{mx: []string{"mx1.mail.example."}, txt: map[string][]string{"aliaszero._domainkey.example.com": {rec}}})
		if got := strings.Contains(out.String(), warn); got != want {
			t.Fatalf("next key %s: warning shown=%v, want %v:\n%s", filepath.Base(next), got, want, out.String())
		}
	}
}
