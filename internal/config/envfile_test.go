package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTheEnvFileIsReadAsTextAndNeverRun(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "env")
	ran := filepath.Join(dir, "RAN")
	body := "# comment\n\nALIASZERO_ALIASES=BuildForPeople Support <support@buildforpeople.dev>\nALIASZERO_SMTP_PASSWORD=p$(touch " + ran + ")\nALIASZERO_OWNERS=\"you@gmail.com, you@proton.me\"\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadEnvFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if got["ALIASZERO_ALIASES"] != "BuildForPeople Support <support@buildforpeople.dev>" || got["ALIASZERO_OWNERS"] != "you@gmail.com, you@proton.me" || got["ALIASZERO_SMTP_PASSWORD"] != "p$(touch "+ran+")" {
		t.Fatalf("got %q", got)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("a value was run as a command")
	}
	if err := os.WriteFile(p, []byte("export X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnvFile(p); err == nil {
		t.Fatal("a line that is not KEY=value was accepted")
	}
}
