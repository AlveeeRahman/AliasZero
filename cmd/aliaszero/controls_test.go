package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestAddressStatesAndBlocksFromTheCommandLine(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir)
	run := func(cmd string, args ...string) (string, error) {
		var out bytes.Buffer
		err := manage(cmd, append([]string{"--env", env}, args...), &out, quiet)
		return out.String(), err
	}

	if _, err := run("pause", "nobody@example.com"); err == nil {
		t.Fatal("paused an address that is not configured")
	}
	if out, err := run("pause", "Support@Example.com"); err != nil || !strings.Contains(out, "support@example.com is paused") {
		t.Fatalf("pause: %v %s", err, out)
	}
	if out, _ := run("addresses"); !strings.Contains(out, "paused") {
		t.Fatalf("addresses:\n%s", out)
	}
	if out, err := run("disable", "support@example.com"); err != nil || !strings.Contains(out, "refused") {
		t.Fatalf("disable: %v %s", err, out)
	}
	if out, err := run("enable", "support@example.com"); err != nil || !strings.Contains(out, "forwards mail again") {
		t.Fatalf("enable: %v %s", err, out)
	}
	if out, _ := run("addresses"); !strings.Contains(out, "on") || strings.Contains(out, "paused") || strings.Contains(out, "disabled") {
		t.Fatalf("addresses after enable:\n%s", out)
	}

	if _, err := run("block", "not an address"); err == nil {
		t.Fatal("blocked nonsense")
	}
	if out, err := run("block", "pest@spam.example"); err != nil || !strings.Contains(out, "blocked") {
		t.Fatalf("block: %v %s", err, out)
	}
	if out, _ := run("block", "PEST@spam.example"); !strings.Contains(out, "already") {
		t.Fatalf("block twice: %s", out)
	}
	if _, err := run("block", "@junk.example"); err != nil {
		t.Fatal(err)
	}
	out, _ := run("blocks")
	if strings.Contains(out, "pest@spam.example") || !strings.Contains(out, "@junk.example") {
		t.Fatalf("blocks must mask addresses and show domains:\n%s", out)
	}
	if _, err := run("unblock", "@junk.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("unblock", "@junk.example"); err == nil {
		t.Fatal("unblocked twice")
	}
}
