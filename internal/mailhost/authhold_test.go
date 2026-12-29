package mailhost

import (
	"bytes"
	"context"
	"html"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A domain is not ready once and for all. After its check passed, the
// customer changed SPF to include a record ending in +all: the panel showed
// Wrong but still made a mailbox, and mail forged From the domain then got
// dmarc=pass at the mail server. Now, while the latest check found the SPF
// or DMARC record wrong or gone (an answer, not a failed lookup), no new
// mailbox is made, with the reason. The daily check shows it on the panel
// and logs it for the operator, and after AuthFailLimit failing days in a
// row the domain is held, which the panel, the log and the customer list
// say. Fixing the record and checking again lifts it.
func TestAWeakenedSPFOrDMARCStopsNewMailboxesAndHoldsTheDomain(t *testing.T) {
	f := newPanel(t)
	var logs bytes.Buffer
	f.p.Log = slog.New(slog.NewTextHandler(&logs, nil))
	base := readyDomain(t, f)
	ctx := context.Background()
	mb := func(local string) (int, string) {
		return f.post(base+"/domains/example.test/mailboxes", url.Values{"local": {local}, "password": {"a-long-password"}, "password2": {"a-long-password"}})
	}

	// The customer weakens SPF and presses Check: Wrong, and no mailbox.
	good := f.dns.txt["example.test"]
	f.dns.txt["example.test"] = []string{"v=spf1 mx include:allow.evil.test -all"}
	f.dns.txt["allow.evil.test"] = []string{"v=spf1 +all"}
	f.post(base+"/domains/example.test/check", nil)
	code, body := mb("late")
	if code != 400 || !strings.Contains(body, "SPF") || !strings.Contains(body, html.EscapeString("large share of the internet")) {
		t.Fatalf("mailbox on a domain whose SPF lets every server send: %d\n%s", code, body)
	}
	if len(f.be.mailboxes) != 0 {
		t.Fatalf("mail server got a mailbox: %v", f.be.mailboxes)
	}

	// The daily check finds it too: banner, operator log, and a hold after
	// AuthFailLimit days in a row.
	recheckDays(t, f, 1)
	page := f.get(base)
	if !strings.Contains(page, "lets mail forged") || !strings.Contains(page, "New mailboxes") {
		t.Fatalf("customer not told:\n%s", page)
	}
	if !strings.Contains(logs.String(), "SPF or DMARC") {
		t.Fatalf("operator not told:\n%s", logs.String())
	}
	d, _ := f.store.Domain(ctx, 1, "example.test")
	if !d.HeldAt.IsZero() {
		t.Fatal("held after one day")
	}
	recheckDays(t, f, AuthFailLimit-1)
	d, _ = f.store.Domain(ctx, 1, "example.test")
	if d.HeldAt.IsZero() || d.AuthFailing != AuthFailLimit {
		t.Fatalf("not held after %d failing days: %+v", AuthFailLimit, d)
	}
	if page := f.get(base); !strings.Contains(page, "Held") || !strings.Contains(page, "keep working") {
		t.Fatalf("panel doesn't say the domain is held:\n%s", page)
	}
	if !strings.Contains(logs.String(), "held") || !strings.Contains(logs.String(), "Stalwart") {
		t.Fatalf("operator not told of the hold:\n%s", logs.String())
	}
	if code, _ := mb("late"); code != 400 {
		t.Fatal("mailbox made on a held domain")
	}

	// The customer fixes SPF and checks: the hold is lifted at once.
	f.dns.txt["example.test"] = good
	f.post(base+"/domains/example.test/check", nil)
	d, _ = f.store.Domain(ctx, 1, "example.test")
	if !d.HeldAt.IsZero() || d.AuthFailing != 0 {
		t.Fatalf("hold not lifted after the fix: %+v", d)
	}
	if code, body := mb("late"); code != 200 || strings.Contains(body, "can't be made") {
		t.Fatalf("mailbox after the fix: %d\n%s", code, body)
	}

	// DMARC removed: the same.
	dmarc := f.dns.txt["_dmarc.example.test"]
	delete(f.dns.txt, "_dmarc.example.test")
	f.post(base+"/domains/example.test/check", nil)
	if code, body := mb("later"); code != 400 || !strings.Contains(body, "DMARC") {
		t.Fatalf("mailbox with DMARC gone: %d\n%s", code, body)
	}
	f.dns.txt["_dmarc.example.test"] = dmarc
}

// A DNS lookup that fails says nothing about the records, so it neither
// refuses a mailbox nor counts toward a hold.
func TestAFailedLookupDoesNotHoldADomain(t *testing.T) {
	f := newPanel(t)
	base := readyDomain(t, f)
	ctx := context.Background()
	f.p.Resolver = &failDNS{fakeDNS: f.dns}
	for i := 0; i < AuthFailLimit+1; i++ {
		f.clock = f.clock.Add(RecheckEvery + time.Minute)
		if _, err := f.p.Recheck(ctx); err != nil {
			t.Fatal(err)
		}
	}
	d, _ := f.store.Domain(ctx, 1, "example.test")
	if d.AuthFailing != 0 || !d.HeldAt.IsZero() {
		t.Fatalf("failed lookups counted: %+v", d)
	}
	f.p.Resolver = f.dns
	if code, body := f.post(base+"/domains/example.test/mailboxes", url.Values{"local": {"jane"}, "password": {"a-long-password"}, "password2": {"a-long-password"}}); code != 200 || strings.Contains(body, "can't be made") {
		t.Fatalf("mailbox: %d\n%s", code, body)
	}
}
