package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// --json prints JSON Lines that a script or an agent can read: one object
// per check and a last result line, with the same outcome as the text.
func TestDoctorJSONLines(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir)
	var text, js bytes.Buffer
	textFailed := doctor([]string{"--env", env}, &text, quiet, fakeDNS{err: errors.New("no network")})
	jsonFailed := doctor([]string{"--json", "--env", env}, &js, quiet, fakeDNS{err: errors.New("no network")})
	if textFailed != jsonFailed {
		t.Fatalf("text failed %v, json failed %v", textFailed, jsonFailed)
	}
	var lines []map[string]string
	sc := bufio.NewScanner(&js)
	for sc.Scan() {
		var m map[string]string
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not JSON: %q", sc.Text())
		}
		lines = append(lines, m)
	}
	if len(lines) < 3 {
		t.Fatalf("too few lines: %v", lines)
	}
	if lines[0]["level"] != "ok" || lines[0]["message"] == "" {
		t.Fatalf("first line %v", lines[0])
	}
	if last := lines[len(lines)-1]; last["result"] != "pass" {
		t.Fatalf("last line %v", last)
	}

	var bad bytes.Buffer
	if !doctor([]string{"--json", "--env", dir + "/missing.env"}, &bad, quiet, fakeDNS{}) {
		t.Fatal("a missing settings file should fail")
	}
	if !bytes.HasSuffix(bad.Bytes(), []byte("{\"result\":\"fail\"}\n")) {
		t.Fatalf("got %q", bad.String())
	}
}
