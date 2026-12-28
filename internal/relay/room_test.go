package relay

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func scanRoom(t *testing.T) string {
	t.Helper()
	for _, c := range []string{"soffice", "pdftoppm"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skip("needs " + c)
		}
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	dir, _ := filepath.Abs("../../scanroom")
	t.Setenv("SCANROOM_TEST_CMD", py+" -I "+dir+"/convert.py")
	return py + " -I " + dir + "/serve.py"
}

const odd = `{\rtf1\ansi The contract\par{\object\objemb x}}`

func TestSafeCopyFollows(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.ScanRoom = ShieldOn, scanRoom(t)
	ctx := context.Background()
	f.take(t, withFile("s1", "<p>See attached</p>", "contract.rtf", odd))
	if got := f.last(); strings.Contains(got, "objemb") || !strings.Contains(strings.ReplaceAll(got, "=\r\n", ""), "follows in a few minutes") {
		t.Fatal(got)
	}
	n := len(f.sender.out)
	if done, err := f.relay.VisitScanRoom(ctx); done != 1 || err != nil {
		t.Fatal(done, err)
	}
	got := f.last()
	if len(f.sender.out) != n+1 || !strings.Contains(got, "contract.rtf (safe copy).pdf") || !strings.Contains(got, "application/pdf") || !strings.Contains(got, "In-Reply-To: <s1@") {
		t.Fatal(got[:min(len(got), 1500)])
	}
	if done, err := f.relay.VisitScanRoom(ctx); done != 0 || err != nil {
		t.Fatal("the room was opened with nothing to do", done, err)
	}
	if l, _ := f.relay.store.ListQuarantine(ctx); len(l) != 1 {
		t.Fatal("the original is gone")
	}
}

func TestADocumentThatJamsTheRoomRingsTheAlarm(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	dir, _ := filepath.Abs("../../scanroom")
	t.Setenv("SCANROOM_TEST_CMD", py+" -Ic __import__('os').abort()")
	f := newFixture(t)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.ScanRoom = ShieldOn, py+" -I "+dir+"/serve.py"
	f.take(t, withFile("s1", "<p>See attached</p>", "contract.rtf", odd))
	if done, err := f.relay.VisitScanRoom(context.Background()); done != 1 || err != nil {
		t.Fatal(done, err)
	}
	if got := f.last(); !strings.Contains(got, "Subject: Warning about an attachment") {
		t.Fatal(got)
	}
}

// A room that never answers costs three tries, then the owner is told.
func TestDeadScanRoom(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.ScanRoom = ShieldOn, "/bin/false"
	ctx := context.Background()
	f.take(t, withFile("s1", "<p>See attached</p>", "contract.rtf", odd))
	n := len(f.sender.out)
	for i := 0; i < roomTries; i++ {
		_, _ = f.relay.VisitScanRoom(ctx)
	}
	if len(f.sender.out) != n+1 {
		t.Fatalf("%d mails", len(f.sender.out)-n)
	}
	if j, _ := f.relay.store.RoomJobs(ctx); len(j) != 0 {
		t.Fatal(j)
	}
}
