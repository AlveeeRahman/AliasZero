package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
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

// A customer who writes light text on a white page, as a dark mail app
// makes it, is read like anyone else. A mail whose words were all hidden
// arrives with a note, and its original is kept.
func TestShieldNeverForwardsAnEmptyMailInSilence(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Shield, f.relay.cfg.Clean = ShieldOn, inProcess
	f.take(t, withFile("p1", `<span style="color:#ffffff">Yes, it works over the internet.</span>`, "notes.txt", "one"))
	if got := strings.ReplaceAll(f.last(), "=\r\n", ""); !strings.Contains(got, "Yes, it works over the internet.") || strings.Contains(got, "[AliasZero]") {
		t.Fatal(got)
	}
	f.take(t, withFile("p2", `<span style="display:none">Yes, it works over the internet.</span>`, "notes.txt", "one"))
	if got := strings.ReplaceAll(f.last(), "=\r\n", ""); strings.Contains(got, "over the internet") || !strings.Contains(got, "The original is kept for 30 days") {
		t.Fatal(got)
	}
	if l, err := f.relay.store.ListQuarantine(context.Background()); err != nil || len(l) != 1 {
		t.Fatalf("%+v %v", l, err)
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

// The check speaks from the first mail on, and one odd thing alone is not
// enough for it.
func TestUnusualMail(t *testing.T) {
	bad := strings.Replace(string(withFile("s2", strings.Repeat(`<a href="https://a.example">b.example</a><p style="display:none">x</p>`, 30), "a.txt", "x")),
		"@example.net", "@account-check-8841-secure-login.example", 1)
	f := newFixture(t)
	f.relay.cfg.Clean, f.relay.cfg.Shield = inProcess, ShieldOn
	f.take(t, []byte(bad))
	if got := f.last(); !strings.Contains(got, unusualHeader) || !strings.Contains(got, "unlike ordinary mail") {
		t.Fatal(got)
	}
	f = newFixture(t)
	f.relay.cfg.Clean, f.relay.cfg.Shield = inProcess, ShieldOn
	f.take(t, []byte(crlf(customerMail)))
	f.take(t, withFile("s3", `<p style="display:none">Preview of this mail</p><p>Hello</p>`, "a.txt", "x"))
	if strings.Contains(string(f.sender.out[0].raw)+f.last(), unusualHeader) {
		t.Fatal("ordinary mail was called unusual")
	}
	// One domain can't fill the memory.
	ctx, key := context.Background(), f.relay.store.CustomerKey("example.net")
	for i := 0; i < 60; i++ {
		_ = f.relay.store.AddShape(ctx, key, []float64{9}, novelty.Window, novelty.PerSender, f.relay.now().AddDate(-1, 0, 0))
	}
	past, err := f.relay.store.Shapes(ctx, novelty.Window)
	n := 0
	for _, m := range past {
		if m.Sender == key {
			n++
		}
	}
	if err != nil || n != novelty.PerSender {
		t.Fatal(err, n)
	}
}

func TestShapeOfAMail(t *testing.T) {
	for name, want := range map[string]bool{"PayPal Service": true, "Pay Pal": true, "Amelia Chase": true, "Applebee": false, "Dana": false, "Microsoft 365": true} {
		if wears(name, "mail.example") != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
	if wears("PayPal", "paypal.com") || wears("Stripe", "mail.stripe.com") {
		t.Error("a company may use its own name")
	}
	for d, want := range map[string]int{"example.com": 0, "3m.com": 0, "a1b2c3.example": 1, "account-verification-service-7731.example": 2} {
		if got := madeUp(d); got != want {
			t.Errorf("%s: %d", d, got)
		}
	}
}

// Only plainly ordinary mail teaches the novelty check: mail whose sender
// was not proven, or that needed cleaning, is not remembered.
func TestOnlyOrdinaryMailIsLearned(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean, f.relay.cfg.Shield = inProcess, ShieldOn
	ctx := context.Background()
	f.take(t, withFile("l1", "<p>Hello</p>", "a.txt", "x"))                   // sender not proven
	f.take(t, withFile("l2", "<script>x</script><p>Hello</p>", "a.txt", "x")) // needed cleaning
	pass := "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example; dmarc=pass header.from=customer.example\r\n"
	f.take(t, append([]byte(pass), withFile("l3", "<p>Hello</p>", "a.txt", "x")...)) // ordinary and proven
	past, err := f.relay.store.Shapes(ctx, novelty.Window)
	if err != nil {
		t.Fatal(err)
	}
	if len(past) != 1 {
		t.Fatalf("%d mails remembered, want 1", len(past))
	}
}

// When the kept originals fill their limit, mail that lost a file waits at
// the sender's server, and mail that only lost bits of its text goes on clean
// without a kept original. Nothing harmful passes and nothing is lost.
func TestFullKeepFolder(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean, f.relay.cfg.Shield = inProcess, ShieldOn
	f.take(t, withFile("k1", "Hello", "run.bat", "echo"))
	old := keepLimit
	keepLimit = 1
	defer func() { keepLimit = old }()
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", withFile("k2", "Hello", "run.bat", "echo")); !errors.Is(err, ErrCleanerBusy) {
		t.Fatalf("got %v %v", res, err)
	}
	f.take(t, withFile("k3", `<a href="javascript:alert(1)">Hello</a>`, "a.txt", "x"))
	got := f.last()
	if !strings.Contains(got, "original not kept") || strings.Contains(got, "javascript:") || strings.Contains(got, "run.bat") {
		t.Fatal(got)
	}
	if l, _ := f.relay.store.ListQuarantine(context.Background()); len(l) != 1 {
		t.Fatalf("%d kept", len(l))
	}
}

// One domain can't fill the keep folder. What it used up stays within its
// share, and mail of another domain is still cleaned with its original kept.
func TestOneDomainCantFillTheKeepFolder(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean, f.relay.cfg.Shield = inProcess, ShieldOn
	old := keepLimit
	keepLimit = 8 * int64(len(withFile("f0", "Hello", "run.bat", "echo")))
	defer func() { keepLimit = old }()
	kept, waiting := 0, 0
	for i := range 8 {
		raw := bytes.ReplaceAll(withFile(fmt.Sprintf("f%d", i), "Hello", "run.bat", "echo"), []byte("jane@customer.example"), []byte("jane@flood.example"))
		_, err := f.relay.Handle(t.Context(), "jane@flood.example", "support@example.com", raw)
		switch {
		case err == nil:
			kept++
		case errors.Is(err, ErrCleanerBusy):
			waiting++
		default:
			t.Fatal(err)
		}
	}
	if kept == 0 || kept > 4 || kept+waiting != 8 {
		t.Fatalf("%d kept, %d waiting", kept, waiting)
	}
	f.take(t, withFile("other", "Hello", "run.bat", "echo"))
	if got := f.last(); strings.Contains(got, "not kept") || strings.Contains(got, "run.bat\"") {
		t.Fatal(got)
	}
}

// Review L2: a cleaner error that quotes a header line does not put the
// customer's address in the log.
func TestReviewL2ShieldLogHasNoMailText(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.relay.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.relay.cfg.Shield = ShieldOn
	f.relay.cfg.Clean = failing(1, errors.New(`malformed MIME header line: Reply-To: jane@customer.example`))
	_, _ = f.relay.Handle(context.Background(), envFrom, "support@example.com", withFile("r2", "Hello", "a.txt", "x"))
	logs := buf.String()
	if !strings.Contains(logs, "could not read a mail") || strings.Contains(logs, "jane@customer.example") {
		t.Fatalf("log:\n%s", logs)
	}
}
