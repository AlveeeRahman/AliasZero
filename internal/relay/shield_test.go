package relay

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/novelty"
	"github.com/AlveeeRahman/AliasZero/internal/shield"
	"github.com/AlveeeRahman/AliasZero/internal/shield/box"
)

// inProcess is the cleaner without its box, which has tests of its own.
func inProcess(_ context.Context, h textproto.MIMEHeader, body []byte, opt shield.Options) (textproto.MIMEHeader, []byte, *shield.Report, error) {
	return shield.Clean(h, body, opt)
}

// failing is a cleaner that answers err from its nth run on.
func failing(n int, err error) Cleaner {
	return func(ctx context.Context, h textproto.MIMEHeader, body []byte, opt shield.Options) (textproto.MIMEHeader, []byte, *shield.Report, error) {
		if n--; n <= 0 {
			return nil, nil, &shield.Report{}, err
		}
		return inProcess(ctx, h, body, opt)
	}
}

// withFile is customerMail with an HTML body and one attached file.
func withFile(id, page, file, data string) []byte {
	head, _, _ := strings.Cut(customerMail, "\n\n")
	var keep []string
	for _, l := range strings.Split(head, "\n") {
		if low := strings.ToLower(l); strings.HasPrefix(low, "content-") || strings.HasPrefix(low, "mime-") {
			continue
		}
		keep = append(keep, l)
	}
	m := strings.Replace(strings.Join(keep, "\n"), "<c1@", "<"+id+"@", 1) + "\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/html\n\n" + page +
		"\n--b\nContent-Type: application/octet-stream; name=\"" + file + "\"\nContent-Disposition: attachment; filename=\"" + file + "\"\n\n" + data + "\n--b--\n"
	return []byte(crlf(m))
}

func (f *fixture) take(t *testing.T, raw []byte) {
	t.Helper()
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
}

func (f *fixture) last() string { return string(f.sender.out[len(f.sender.out)-1].raw) }

func TestShieldIsOffByDefault(t *testing.T) {
	f := newFixture(t)
	f.take(t, withFile("s1", "<script>x</script>Hello", "run.bat", "echo"))
	if got := f.last(); strings.Contains(got, shieldHeader) || !strings.Contains(got, "<script>") || !strings.Contains(got, "run.bat") {
		t.Fatal(got)
	}
}

func TestShieldWatchChangesNothing(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldWatch, inProcess
	f.take(t, withFile("s1", "<script>x</script>Hello", "run.bat", "echo"))
	got := f.last()
	if !strings.Contains(got, "watching, nothing was changed") || !strings.Contains(got, "<script>") || !strings.Contains(got, "run.bat") {
		t.Fatal(got)
	}
	if l, _ := f.relay.store.ListQuarantine(context.Background()); len(l) != 0 {
		t.Fatal("watching kept a copy")
	}
}

func TestShieldForwardsAtOnceAndKeepsTheOriginal(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, inProcess
	raw := withFile("s1", "<script>x</script>Hello", "run.bat", "echo")
	f.take(t, raw)
	got := f.last()
	if strings.Contains(got, "<script>") || strings.Contains(got, "filename") || !strings.Contains(got, "Hello") || !strings.Contains(got, "[AliasZero]") {
		t.Fatal(got)
	}
	ctx := context.Background()
	l, err := f.relay.store.ListQuarantine(ctx)
	if err != nil || len(l) != 1 || l[0].Reason != "shield" {
		t.Fatalf("%+v %v", l, err)
	}
	if !strings.Contains(strings.ReplaceAll(got, "=\r\n", ""), "aliaszero release "+l[0].ID) {
		t.Fatal("the note does not say how to get the original")
	}
	// The same mail delivered again is still one mail.
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", raw); err != nil || res != Dropped {
		t.Fatalf("got %v %v", res, err)
	}
	if ok, err := f.relay.store.ReleaseQuarantine(ctx, l[0].ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	n := len(f.sender.out)
	if done, err := f.relay.ForwardReleased(ctx); done != 1 || err != nil {
		t.Fatal(done, err)
	}
	if len(f.sender.out) != n+1 || !strings.Contains(f.last(), "<script>") || !strings.Contains(f.last(), "run.bat") {
		t.Fatal("the original did not arrive as it came: ", len(f.sender.out)-n, f.last())
	}
}

// Ordinary mail gets no note, no copy and keeps its text.
func TestShieldLeavesOrdinaryMailQuiet(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, inProcess
	f.take(t, []byte(crlf(customerMail)))
	f.take(t, withFile("s2", "<p>Hello <b>there</b></p>", "notes.txt", "one, two"))
	got := f.last()
	if strings.Contains(got, "[AliasZero]") || !strings.Contains(got, "<b>there</b>") || !strings.Contains(got, "notes.txt") {
		t.Fatal(got)
	}
	if l, _ := f.relay.store.ListQuarantine(context.Background()); len(l) != 0 {
		t.Fatal("kept a copy of ordinary mail")
	}
}

func TestShieldOnBrokenMail(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, inProcess
	raw := []byte(strings.Replace(string(withFile("s1", "Hello", "a.txt", "x")), "boundary=b", "x=y", 1))
	f.take(t, raw)
	if l, _ := f.relay.store.ListQuarantine(context.Background()); len(l) != 1 || !strings.Contains(f.last(), "aliaszero release") {
		t.Fatal("a mail that can't be read was lost or passed on: " + f.last())
	}
}

// A mail that breaks the cleaner is still delivered as a note, with the
// original kept, and the owner is told that this was no accident.
func TestAMailThatStopsTheCleanerRingsTheAlarm(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, failing(1, box.ErrStopped)
	f.take(t, withFile("s1", "Hello", "a.txt", "x"))
	got := strings.ReplaceAll(f.last(), "=\r\n", "")
	if l, _ := f.relay.store.ListQuarantine(context.Background()); len(l) != 1 || !strings.Contains(got, "treat the sender as hostile") || !strings.Contains(got, "aliaszero release "+l[0].ID) {
		t.Fatal(got)
	}
}

// Whatever happens to the cleaner, a shield that only watches changes and
// delays nothing.
func TestWatchingNeverGetsInTheWay(t *testing.T) {
	for _, err := range []error{box.ErrStopped, box.ErrNotStarted, box.ErrBusy, shield.ErrUnreadable} {
		f := newFixture(t)
		raw := withFile("s1", "<script>x</script>Hello", "run.bat", "echo")
		f.take(t, raw)
		_, want, _ := strings.Cut(f.last(), "\r\n\r\n")
		f = newFixture(t)
		f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldWatch, failing(1, err)
		f.take(t, raw)
		if _, got, _ := strings.Cut(f.last(), "\r\n\r\n"); got != want || !strings.Contains(f.last(), shieldHeader) {
			t.Errorf("%v: the mail changed", err)
		}
		if l, _ := f.relay.store.ListQuarantine(context.Background()); len(l) != 0 {
			t.Errorf("%v: watching kept a copy", err)
		}
	}
}

// When the server can't run the cleaner at all, mail still arrives and says
// that nobody looked. When it is only busy, the sender tries again.
func TestACleanerThatDoesNotWorkHere(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, failing(1, box.ErrNotStarted)
	f.take(t, withFile("s1", "Hello", "a.txt", "x"))
	if got := f.last(); !strings.Contains(got, "not checked") || !strings.Contains(got, "a.txt") {
		t.Fatal(got)
	}
	f.relay.cfg.Clean = failing(1, box.ErrBusy)
	raw := withFile("s2", "Hello", "a.txt", "x")
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); !errors.Is(err, box.ErrBusy) {
		t.Fatalf("got %v", err)
	}
	f.relay.cfg.Clean = inProcess
	f.take(t, raw) // the retry
}

// The second run only adds the note, so the clean copy goes out without it
// being there.
func TestTheNoteDoesNotNeedASecondRun(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, failing(2, box.ErrStopped)
	f.take(t, withFile("s1", "<script>x</script>Hello", "run.bat", "echo"))
	if got := f.last(); strings.Contains(got, "<script>") || !strings.Contains(got, "Hello") || !strings.Contains(got, "[AliasZero]") {
		t.Fatal(got)
	}
}

func TestUnusualMail(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean = inProcess
	f.relay.cfg.Shield, f.relay.cfg.RatePerHour, f.relay.cfg.DomainRatePerHour, f.relay.cfg.DailySendLimit = ShieldOn, 0, 0, 0
	ctx := context.Background()
	key := f.relay.store.CustomerKey("example.net")
	// What everyday mail looks like here: sizes around the customer's mail.
	f.take(t, []byte(crlf(strings.Replace(customerMail, "<c1@", "<c0@", 1))))
	first, _, err := f.relay.store.Shapes(ctx, key, 1)
	if err != nil || len(first) != 1 {
		t.Fatal(first, err)
	}
	size := first[0][0]
	for i := 0; i < novelty.Warm+20; i++ {
		k := f.relay.store.CustomerKey(fmt.Sprintf("d%d.example", i%40))
		if err := f.relay.store.AddShape(ctx, k, []float64{size + float64(i%9)/9 - .4, 0, 0, 0, 0, 0, 0, 0, 0, 0, first[0][10], float64(i % 2), float64(i % 3 / 2), first[0][13]}, novelty.Window, novelty.PerSender, f.relay.now().AddDate(-1, 0, 0)); err != nil {
			t.Fatal(err)
		}
	}
	f.take(t, []byte(crlf(customerMail)))
	if strings.Contains(f.last(), unusualHeader) {
		t.Fatal("ordinary mail was called unusual")
	}
	f.take(t, withFile("s2", strings.Repeat(`<a href="https://a.example">b.example</a><p style="display:none">x</p>`, 30), "a.txt", "x"))
	if !strings.Contains(f.last(), unusualHeader) || !strings.Contains(f.last(), "unlike the mail") {
		t.Fatal(f.last())
	}
	// One domain can't fill the memory.
	for i := 0; i < 60; i++ {
		_ = f.relay.store.AddShape(ctx, key, make([]float64, 14), novelty.Window, novelty.PerSender, f.relay.now().AddDate(-1, 0, 0))
	}
	past, known, err := f.relay.store.Shapes(ctx, key, novelty.Window)
	zero := 0
	for _, r := range past {
		if r[0] == 0 {
			zero++
		}
	}
	if err != nil || !known || zero != novelty.PerSender {
		t.Fatal(err, known, zero)
	}
}
