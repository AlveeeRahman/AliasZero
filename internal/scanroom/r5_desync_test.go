package scanroom

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// fakeRoom speaks the protocol and answers each document with one white
// page. twice answers the first document twice, wrongID answers with
// another number than the one it was sent.
const fakeRoom = `
import sys, struct
inp, out = sys.stdin.buffer, sys.stdout.buffer
mode, n = sys.argv[1], 0
page = b"\0" + struct.pack(">HHH", 1, 2, 2) + b"\xff" * 12
while True:
    rid = inp.read(8)
    if len(rid) != 8:
        break
    k = inp.read(1)[0]
    inp.read(k)
    size = struct.unpack(">I", inp.read(4))[0]
    inp.read(size)
    if mode == "wrongid":
        rid = bytes(8)
    out.write(rid + page)
    if mode == "twice" and n == 0:
        out.write(rid + page)
    out.flush()
    n += 1
`

// FS5: an answer is bound to the document it was asked for. A second
// answer for the document before, or an answer with another number, ends
// the session with ErrDesync instead of becoming the next document's copy.
func TestR5AnswerOutOfTurn(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	f := filepath.Join(t.TempDir(), "room.py")
	if err := os.WriteFile(f, []byte(fakeRoom), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[string][]error{"ok": {nil, nil}, "twice": {nil, ErrDesync}, "wrongid": {ErrDesync}} {
		r, err := Open(context.Background(), py+" -I "+f+" "+mode)
		if err != nil {
			t.Fatal(err)
		}
		for i, w := range want {
			if _, err := r.PDF("pdf", []byte("x")); !errors.Is(err, w) && (w != nil || err != nil) {
				t.Errorf("%s, document %d: %v, want %v", mode, i, err, w)
			}
		}
		_ = r.Close()
	}
	// A second answer for the last document shows when the session ends.
	r, err := Open(context.Background(), py+" -I "+f+" twice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PDF("pdf", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); !errors.Is(err, ErrDesync) {
		t.Errorf("Close: %v", err)
	}
}
