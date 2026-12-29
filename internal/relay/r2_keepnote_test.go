package relay

import (
	"errors"
	"strings"
	"testing"
)

// F12: when the keep folder turns good mail away, the owner hears of it,
// once a day, and is told what waits and how to make room.
func TestR2FullKeepFolderTellsTheOwnerOnceADay(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean, f.relay.cfg.Shield = inProcess, ShieldOn
	old := keepLimit
	keepLimit = 1
	defer func() { keepLimit = old }()
	notes := func() []string {
		var l []string
		for _, s := range f.sender.out {
			if s.rcpt == "owner@gmail.example" && strings.Contains(string(s.raw), "kept originals") {
				l = append(l, string(s.raw))
			}
		}
		return l
	}
	for _, id := range []string{"n1", "n2", "n3"} {
		if _, err := f.relay.Handle(t.Context(), envFrom, "support@example.com", withFile(id, "Hello", "run.bat", "echo")); !errors.Is(err, ErrCleanerBusy) {
			t.Fatalf("%s: %v", id, err)
		}
	}
	l := notes()
	if len(l) != 1 {
		t.Fatalf("%d notes", len(l))
	}
	for _, want := range []string{"waits at the sender", "j***@customer.example", "aliaszero held", "once a day"} {
		if !strings.Contains(strings.ReplaceAll(l[0], "=\r\n", ""), want) {
			t.Errorf("the note does not say %q:\n%s", want, l[0])
		}
	}
	if strings.Contains(l[0], "jane@customer.example") {
		t.Error("the note has the customer's whole address")
	}
}
