package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// doctorLines runs doctor --json with args and returns its check lines.
func doctorLines(t *testing.T, args ...string) []map[string]string {
	t.Helper()
	var js bytes.Buffer
	doctor(args, &js, quiet, fakeDNS{err: errors.New("no network")})
	var lines []map[string]string
	sc := bufio.NewScanner(&js)
	for sc.Scan() {
		var m map[string]string
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not JSON: %q", sc.Text())
		}
		lines = append(lines, m)
	}
	return lines
}

// The JSON levels are all lower case, --json=true works, and doctor says
// whether delivery events are on, naming the service and never its secrets.
// Events behind a local proxy need the proxy trusted, so doctor warns
// without it.
func TestDoctorJSONLevelsAndDeliveryEvents(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	password := strings.Repeat("p", 40)
	env := writeEnv(t, dir, "ALIASZERO_EVENTS_SERVICE=postmark", "ALIASZERO_EVENTS_PASSWORD="+password)
	lines := doctorLines(t, "--json=true", "--env", env)
	if len(lines) < 3 || lines[len(lines)-1]["result"] == "" {
		t.Fatalf("lines %v", lines)
	}
	levels := map[string]bool{"ok": true, "warn": true, "fail": true, "note": true}
	var on, proxyWarn bool
	for _, l := range lines[:len(lines)-1] {
		if !levels[l["level"]] {
			t.Errorf("level %q", l["level"])
		}
		if strings.Contains(l["message"], password) {
			t.Fatal("the events password was printed")
		}
		on = on || l["level"] == "ok" && strings.Contains(l["message"], "delivery events: on for postmark")
		proxyWarn = proxyWarn || l["level"] == "warn" && strings.Contains(l["message"], "ALIASZERO_TRUSTED_PROXIES=127.0.0.1")
	}
	if !on || !proxyWarn {
		t.Fatalf("events line %v, proxy warning %v: %v", on, proxyWarn, lines)
	}

	env = writeEnv(t, dir, "ALIASZERO_EVENTS_SERVICE=postmark", "ALIASZERO_EVENTS_PASSWORD="+password, "ALIASZERO_TRUSTED_PROXIES=127.0.0.1")
	for _, l := range doctorLines(t, "--json", "--env", env) {
		if strings.Contains(l["message"], "ALIASZERO_TRUSTED_PROXIES is empty") {
			t.Fatal("warned with a trusted proxy set")
		}
	}

	env = writeEnv(t, dir)
	off := false
	for _, l := range doctorLines(t, "-json", "--env", env) {
		off = off || strings.Contains(l["message"], "delivery events: off")
	}
	if !off {
		t.Fatal("no line says delivery events are off")
	}

	// --json=false prints text.
	var text bytes.Buffer
	doctor([]string{"--json=false", "--env", env}, &text, quiet, fakeDNS{err: errors.New("no network")})
	if strings.HasPrefix(text.String(), "{") || !strings.Contains(text.String(), "WARN lines do not stop mail") {
		t.Fatalf("text output %q", text.String())
	}
}
