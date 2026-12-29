package relay

import (
	"context"
	"encoding/base64"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// When the time for a batch runs out, the document stays held with a note. It
// is never sent as it came, and it is not tried again and again.
func TestADocumentThatUsesUpTheTimeIsHeld(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	dir, _ := filepath.Abs("../../scanroom")
	t.Setenv("SCANROOM_TEST_CMD", py+" -Ic __import__('time').sleep(30)")
	t.Setenv("SCANROOM_TEST_BATCH", "1")
	f := newFixture(t)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.ScanRoom = ShieldOn, py+" -I "+dir+"/serve.py"
	f.take(t, withFile("s1", "<p>See attached</p>", "contract.rtf", odd))
	if done, err := f.relay.VisitScanRoom(t.Context()); done != 1 || err != nil {
		t.Fatal(done, err)
	}
	note := f.last()
	part := note[strings.Index(note, "base64\r\n\r\n")+10:]
	text, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(part[:strings.Index(part, "\r\n--")], "\r\n", ""))
	body := string(text)
	if !strings.Contains(body, "Held: there was no time left") || !strings.Contains(body, "aliaszero release ") || strings.Contains(note, "NOT CHECKED") {
		t.Fatal(body)
	}
	if j, _ := f.relay.store.RoomJobs(t.Context()); len(j) != 0 {
		t.Fatal("it would be tried again", j)
	}
	if l, _ := f.relay.store.ListQuarantine(t.Context()); len(l) != 1 {
		t.Fatal("the original is gone")
	}
}

// A room that never answers costs three tries, with longer waits between
// them, then the owner is told that the document stays held.
func TestDeadScanRoom(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.ScanRoom = ShieldOn, "/bin/false"
	ctx := context.Background()
	f.take(t, withFile("s1", "<p>See attached</p>", "contract.rtf", odd))
	n := len(f.sender.out)
	at := time.Now()
	f.relay.now = func() time.Time { return at }
	_, _ = f.relay.VisitScanRoom(ctx)
	// A minute later the room is not opened again: it failed just now.
	at = at.Add(time.Minute)
	_, _ = f.relay.VisitScanRoom(ctx)
	if j, _ := f.relay.store.RoomJobs(ctx); len(j) != 1 || j[0].Tries != 1 {
		t.Fatalf("tried again at once: %+v", j)
	}
	for i := 1; i < roomTries; i++ {
		at = at.Add(time.Hour)
		_, _ = f.relay.VisitScanRoom(ctx)
	}
	if len(f.sender.out) != n+1 {
		t.Fatalf("%d mails", len(f.sender.out)-n)
	}
	// The room took the document and then stopped, so the document may be
	// what stopped it: it is never sent as it came.
	got := f.last()
	if !strings.Contains(got, "Subject: No safe copy of an attachment") || strings.Contains(got, "NOT CHECKED") {
		t.Fatal(got[:min(len(got), 1500)])
	}
	// A room that can't be opened at all never saw the document, but it may
	// be down because a document stopped it: the document stays held too.
	f = newFixture(t)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.ScanRoom = ShieldOn, "/nonexistent/scanroom"
	f.take(t, withFile("s2", "<p>See attached</p>", "contract.rtf", odd))
	f.relay.now = func() time.Time { return at }
	for i := 0; i < roomTries; i++ {
		at = at.Add(time.Hour)
		_, _ = f.relay.VisitScanRoom(ctx)
	}
	if got := f.last(); !strings.Contains(got, "Subject: No safe copy of an attachment") || strings.Contains(got, "NOT CHECKED") || !strings.Contains(roomNote(t, got), "Held: no safe copy could be made of contract.rtf") {
		t.Fatal(got[:min(len(got), 1500)])
	}
	if j, _ := f.relay.store.RoomJobs(ctx); len(j) != 0 {
		t.Fatal(j)
	}
}
