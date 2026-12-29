package relay

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// F19: a room that never answers holds up one visit, not the next. The job
// that used up the time is counted as tried before the room reads it and
// ends with a note, so the next visit goes on with the jobs behind it.
func TestR2StalledRoomDoesNotStallTheNextVisit(t *testing.T) {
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
	f.take(t, withFile("slow1", "<p>See attached</p>", "slow.rtf", odd))
	f.take(t, withFile("next1", "<p>See attached</p>", "after.rtf", odd))
	jobs, _ := f.relay.store.RoomJobs(t.Context())
	if len(jobs) != 2 {
		t.Fatalf("%d jobs", len(jobs))
	}
	if done, err := f.relay.VisitScanRoom(t.Context()); done != 1 || err != nil {
		t.Fatal(done, err)
	}
	left, _ := f.relay.store.RoomJobs(t.Context())
	if len(left) != 1 || left[0].ID != jobs[1].ID || left[0].Tries != 0 {
		t.Fatalf("after the stalled visit: %+v", left)
	}
	if done, err := f.relay.VisitScanRoom(t.Context()); done != 1 || err != nil {
		t.Fatal("the next visit did not go on with the next job:", done, err)
	}
}
