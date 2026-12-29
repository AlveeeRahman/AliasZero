package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"
)

// TestRoomDouble is not a test: run by the tests below as the scan room
// command, it speaks the room's protocol (scanroom/serve.py and the lab's
// room.py) and does what SCANROOM_DOUBLE says.
//
//	ok      one small white page for every document
//	kill    like ok, but a document holding KILL is answered with a byte
//	        that makes no sense, and the session ends
//	huge    two pages of noise for every document
//	twice   one white page as wide as the W=nn the document holds, and a
//	        document holding EXTRA is answered twice
func TestRoomDouble(t *testing.T) {
	mode := os.Getenv("SCANROOM_DOUBLE")
	if mode == "" {
		t.Skip("only run as the scan room")
	}
	in, out := bufio.NewReader(os.Stdin), bufio.NewWriter(os.Stdout)
	rnd := rand.New(rand.NewSource(1))
	for {
		id := make([]byte, 8)
		if _, err := io.ReadFull(in, id); err != nil {
			break
		}
		k, err := in.ReadByte()
		if err != nil {
			break
		}
		kind := make([]byte, k)
		var n [4]byte
		if _, err := io.ReadFull(in, kind); err != nil {
			break
		}
		if _, err := io.ReadFull(in, n[:]); err != nil {
			break
		}
		doc := make([]byte, binary.BigEndian.Uint32(n[:]))
		if _, err := io.ReadFull(in, doc); err != nil {
			break
		}
		if mode == "kill" && bytes.Contains(doc, []byte("KILL")) {
			out.Write(id)
			out.WriteByte(7)
			out.Flush()
			os.Exit(0)
		}
		pages, w, h := 1, 20, 26
		if mode == "huge" {
			pages, w, h = 2, 300, 300
		}
		times := 1
		if mode == "twice" {
			if i := bytes.Index(doc, []byte("W=")); i >= 0 && i+4 <= len(doc) {
				w = int(doc[i+2]-'0')*10 + int(doc[i+3]-'0')
			}
			if bytes.Contains(doc, []byte("EXTRA")) {
				times = 2
			}
		}
		for ; times > 0; times-- {
			out.Write(id)
			out.WriteByte(0)
			_ = binary.Write(out, binary.BigEndian, uint16(pages))
			for p := 0; p < pages; p++ {
				_ = binary.Write(out, binary.BigEndian, [2]uint16{uint16(w), uint16(h)})
				row := make([]byte, 3*w)
				for y := 0; y < h; y++ {
					for i := range row {
						row[i] = 255
						if mode == "huge" {
							row[i] = byte(rnd.Intn(256))
						}
					}
					out.Write(row)
				}
			}
		}
		out.Flush()
	}
	os.Exit(0)
}

// roomDouble sets the room command to this test binary acting as the room.
func roomDouble(t *testing.T, f *fixture, mode string) {
	t.Helper()
	t.Setenv("SCANROOM_DOUBLE", mode)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.ScanRoom = ShieldOn, os.Args[0]+" -test.run=^TestRoomDouble$"
}

// withFiles is customerMail with an HTML body and several files.
func withFiles(id string, files ...string) []byte {
	raw := string(withFile(id, "<p>See attached</p>", files[0], files[1]))
	var more strings.Builder
	for i := 2; i < len(files); i += 2 {
		more.WriteString("--b\r\nContent-Type: application/octet-stream; name=\"" + files[i] + "\"\r\nContent-Disposition: attachment; filename=\"" + files[i] + "\"\r\n\r\n" + files[i+1] + "\r\n")
	}
	return []byte(strings.Replace(raw, "--b--", more.String()+"--b--", 1))
}

// roomNote is the text part of the room's mail to the owner.
func roomNote(t *testing.T, mail string) string {
	t.Helper()
	part := mail[strings.Index(mail, "base64\r\n\r\n")+10:]
	text, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(part[:strings.Index(part, "\r\n--")], "\r\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// visits opens the room tries times, an hour apart.
func visits(f *fixture, tries int) {
	at := time.Now()
	f.relay.now = func() time.Time { return at }
	for i := 0; i < tries; i++ {
		_, _ = f.relay.VisitScanRoom(context.Background())
		at = at.Add(3 * time.Hour)
	}
}

const killDoc = `{\rtf1\ansi KILL{\object\objemb x}}`

// F4: a document that takes the room over and ends its session must not
// get the documents after it mailed as they came. They stay held.
func TestTakenOverRoomHoldsTheRest(t *testing.T) {
	f := newFixture(t)
	roomDouble(t, f, "kill")
	payload := `{\rtf1\ansi PAYLOAD-AS-IT-CAME{\object\objemb y}}`
	f.take(t, withFiles("k1", "first.rtf", killDoc, "payload.rtf", payload))
	n := len(f.sender.out)
	visits(f, roomTries)
	if len(f.sender.out) != n+1 {
		t.Fatalf("%d mails", len(f.sender.out)-n)
	}
	got := f.last()
	if strings.Contains(got, "NOT CHECKED") || strings.Contains(got, base64.StdEncoding.EncodeToString([]byte(payload))[:20]) {
		t.Fatalf("a document was mailed as it came: %s", got[:min(len(got), 1500)])
	}
	text := roomNote(t, got)
	if !strings.Contains(text, "payload.rtf") || !strings.Contains(text, "aliaszero release") {
		t.Fatal(text)
	}
	if j, _ := f.relay.store.RoomJobs(context.Background()); len(j) != 0 {
		t.Fatal("tried again", j)
	}
	if l, _ := f.relay.store.ListQuarantine(context.Background()); len(l) != 1 {
		t.Fatal("the original is gone")
	}
}

// F4: a room that can't be reached at all never gets a document mailed as
// it came either.
func TestUnreachableRoomHolds(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.ScanRoom = ShieldOn, "/nonexistent/scanroom"
	f.take(t, withFile("u1", "<p>See attached</p>", "contract.rtf", odd))
	visits(f, roomTries)
	got := f.last()
	if strings.Contains(got, "NOT CHECKED") || !strings.Contains(got, "Subject: No safe copy of an attachment") || !strings.Contains(roomNote(t, got), "contract.rtf") {
		t.Fatal(got[:min(len(got), 1500)])
	}
	if j, _ := f.relay.store.RoomJobs(context.Background()); len(j) != 0 {
		t.Fatal(j)
	}
}

// F13: safe copies that together are too large to mail stay held with a
// note, so the mail can be sent and the job ends.
func TestHugeSafeCopiesAreBounded(t *testing.T) {
	f := newFixture(t)
	roomDouble(t, f, "huge")
	old := roomMailLimit
	roomMailLimit = 300 << 10
	defer func() { roomMailLimit = old }()
	f.take(t, withFiles("h1", "a.rtf", odd, "b.rtf", odd, "c.rtf", odd))
	n := len(f.sender.out)
	if done, err := f.relay.VisitScanRoom(context.Background()); done != 1 || err != nil {
		t.Fatal(done, err)
	}
	if len(f.sender.out) != n+1 {
		t.Fatalf("%d mails", len(f.sender.out)-n)
	}
	got := f.last()
	if len(got) > roomMailLimit*4/3+64<<10 {
		t.Fatalf("the mail is %d bytes", len(got))
	}
	text := roomNote(t, got)
	if !strings.Contains(text, "too large") || !strings.Contains(got, "a.rtf (safe copy).pdf") {
		t.Fatal(text)
	}
}

// F13: a safe copy that can't be sent costs a try like a room that can't be
// reached, and never makes the job repeat forever or block the others.
func TestSendFailureEndsTheJob(t *testing.T) {
	f := newFixture(t)
	roomDouble(t, f, "ok")
	f.take(t, withFile("f1", "<p>See attached</p>", "contract.rtf", odd))
	f.sender.mu.Lock()
	f.sender.err = errors.New("552 message too large")
	f.sender.mu.Unlock()
	visits(f, roomTries)
	if j, _ := f.relay.store.RoomJobs(context.Background()); len(j) != 0 {
		t.Fatalf("the job is still waiting: %+v", j)
	}
	if l, _ := f.relay.store.ListQuarantine(context.Background()); len(l) != 1 {
		t.Fatal("the original is gone")
	}
}

// An ordinary document still gets its safe copy from the room double.
func TestRoomDoubleSafeCopy(t *testing.T) {
	f := newFixture(t)
	roomDouble(t, f, "ok")
	f.take(t, withFile("o1", "<p>See attached</p>", "contract.rtf", odd))
	if done, err := f.relay.VisitScanRoom(context.Background()); done != 1 || err != nil {
		t.Fatal(done, err)
	}
	if got := f.last(); !strings.Contains(got, "Subject: Safe copy of an attachment") || !strings.Contains(got, "contract.rtf (safe copy).pdf") {
		t.Fatal(got[:min(len(got), 1500)])
	}
}

// F14: a safe copy is a send like a forward. It counts toward the daily cap,
// and once the cap is used up it waits instead of going out uncounted.
func TestSafeCopiesKeepTheDailyCap(t *testing.T) {
	f := newFixture(t)
	roomDouble(t, f, "ok")
	f.take(t, withFile("c1", "<p>See attached</p>", "contract.rtf", odd))
	ctx := context.Background()
	since := f.relay.now().Add(-24 * time.Hour)
	before, _ := f.relay.store.CountEvents(ctx, eventSent, "", since)
	f.relay.cfg.DailySendLimit = 1000
	if done, err := f.relay.VisitScanRoom(ctx); done != 1 || err != nil {
		t.Fatal(done, err)
	}
	after, _ := f.relay.store.CountEvents(ctx, eventSent, "", since)
	if after != before+1 {
		t.Fatalf("the safe copy was not counted: %d -> %d", before, after)
	}
	f.take(t, withFile("c2", "<p>See attached</p>", "deal.rtf", odd))
	f.relay.cfg.DailySendLimit = 1 // the cap is used up now
	n := len(f.sender.out)
	f.relay.VisitScanRoom(ctx)
	for _, m := range f.sender.out[n:] {
		if strings.Contains(string(m.raw), "deal.rtf (safe copy).pdf") {
			t.Fatal("a safe copy went out past the daily cap")
		}
	}
}
