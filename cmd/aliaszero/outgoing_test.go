package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/directsend"
)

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
