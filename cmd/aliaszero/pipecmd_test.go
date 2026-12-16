package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/pipe"
)

func TestPipeSetupPrintsRecords(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, "env")
	if err := os.WriteFile(env, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "line.key")
	pdir := filepath.Join(dir, "pipe")
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	var out bytes.Buffer
	err := pipeCmd([]string{"setup", "--env", env, "--domain", "mail.example", "--line-key", key, "--dir", pdir, "--line-host", "line.mail.example"}, &out, now)
	if err != nil {
		t.Fatal(err)
	}
	id, err := line.LoadKeyFile(key)
	if err != nil {
		t.Fatalf("setup did not make the Line key: %v", err)
	}
	b, err := os.ReadFile(pipePolicyFile(pdir, "mail.example"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := pipe.ParsePolicy(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.LinePin() != id.Pin || p.SealKeyAt(now) == nil {
		t.Fatal("policy does not carry the Line key and a sealing key")
	}
	s := out.String()
	for _, want := range []string{
		"ALIASZERO_PIPE=on",
		"ALIASZERO_LINE_KEY=" + key,
		"ALIASZERO_PIPE_DIR=" + pdir,
		`_aliaszero.mail.example.  TXT  "` + pipe.Signal(b) + `"`,
		"https://aliaszero.mail.example/.well-known/aliaszero.txt",
		"_aliaszero-line._udp.mail.example.  SRV  0 0 7443 line.mail.example.",
		"_7443._udp.line.mail.example.  TLSA  " + pipe.TLSARecord(id.Pin),
		"aliaszero pipe check mail.example",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("setup output lacks %q\n%s", want, s)
		}
	}

	// Running it again keeps the same keys and policy.
	out.Reset()
	if err := pipeCmd([]string{"setup", "--env", env, "--domain", "mail.example", "--line-key", key, "--dir", pdir}, &out, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(pipePolicyFile(pdir, "mail.example"))
	if !bytes.Equal(b, b2) {
		t.Fatal("a second setup changed the policy")
	}
	if strings.Contains(out.String(), "Made the Line key") {
		t.Fatal("a second setup made a new Line key")
	}
}

func TestPipeSetupNeedsFullPaths(t *testing.T) {
	var out bytes.Buffer
	err := pipeCmd([]string{"setup", "--env", filepath.Join(t.TempDir(), "none"), "--domain", "mail.example", "--line-key", "line.key", "--dir", "pipe"}, &out, time.Now())
	if err == nil {
		t.Fatal("relative paths were taken")
	}
}

func TestPipeRefreshRenews(t *testing.T) {
	dir := t.TempDir()
	id, err := line.GenerateKeyFile(filepath.Join(dir, "line.key"))
	if err != nil {
		t.Fatal(err)
	}
	pdir := filepath.Join(dir, "pipe")
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	domains := []string{"mail.example", "other.example"}

	sig, changed, err := pipeRefresh(pdir, id, domains, now, false)
	if err != nil || !changed || len(sig) != 2 {
		t.Fatalf("first refresh: %v %v %v", sig, changed, err)
	}
	if _, changed, _ := pipeRefresh(pdir, id, domains, now.Add(24*time.Hour), false); changed {
		t.Fatal("a refresh with a fresh key changed something")
	}
	keys, _ := pipe.Keys{Dir: pdir}.Load()
	if len(keys) != 1 {
		t.Fatalf("%d keys, want 1", len(keys))
	}

	// Inside the last 30 days of the key a new one is made, and both
	// are published so senders with the old policy still work.
	late := keys[0].Public.Expires.Add(-renewBefore + time.Hour)
	if _, changed, err := pipeRefresh(pdir, id, domains, late, false); err != nil || !changed {
		t.Fatalf("no renewal near expiry: %v", err)
	}
	keys, _ = pipe.Keys{Dir: pdir}.Load()
	if len(keys) != 2 {
		t.Fatalf("%d keys after renewal, want 2", len(keys))
	}
	b, _ := os.ReadFile(pipePolicyFile(pdir, "other.example"))
	p, err := pipe.ParsePolicy(b)
	if err != nil || len(p.Seal) != 2 || p.Domain != "other.example" {
		t.Fatalf("policy after renewal: %+v %v", p, err)
	}

	// rotate always adds a key, and old keys go once long expired.
	if _, _, err := pipeRefresh(pdir, id, domains, late, true); err != nil {
		t.Fatal(err)
	}
	far := late.Add(pipe.SealKeyLife + pipe.KeepAfterExpiry + time.Hour)
	if _, _, err := pipeRefresh(pdir, id, domains, far, false); err != nil {
		t.Fatal(err)
	}
	keys, _ = pipe.Keys{Dir: pdir}.Load()
	for _, k := range keys {
		if k.Public.Expires.Add(pipe.KeepAfterExpiry).Before(far) {
			t.Fatalf("key %s kept after it was long expired", k.Public.ID())
		}
	}
}
