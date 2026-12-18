package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime/quotedprintable"
	"strings"
	"testing"
)

const dmarcFail = "Authentication-Results: mx.cloudflare.net; dkim=none; spf=fail smtp.mailfrom=customer.example; dmarc=fail (p=reject) header.from=customer.example\n"

func handleMail(t *testing.T, f *fixture, raw string) (Result, error) {
	t.Helper()
	return f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(raw)))
}

func TestDMARCLabelIsTheDefault(t *testing.T) {
	f := newFixture(t)
	res, err := handleMail(t, f, dmarcFail+customerMail)
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	if from := header(t, f.sender.out[0].raw).Header.Get("From"); !strings.Contains(from, "Unverified") {
		t.Fatalf("From %q", from)
	}
}

func TestDMARCRejectRefusesOnlyAFail(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCRefuse
	_, err := handleMail(t, f, dmarcFail+customerMail)
	var rej Rejected
	if !errors.As(err, &rej) || len(f.sender.out) != 0 {
		t.Fatalf("got %v, sent %d", err, len(f.sender.out))
	}
	if f.count(t, eventDMARCRefused) != 1 {
		t.Fatal("not counted")
	}
	// A broken or missing record says nothing about the mail, so it is
	// labelled as before.
	for _, ar := range []string{"dmarc=temperror", "dmarc=permerror", "dmarc=none", "dmarc=pass"} {
		f := newFixture(t)
		f.relay.cfg.DMARCPolicy = DMARCRefuse
		res, err := handleMail(t, f, "Authentication-Results: mx.cloudflare.net; "+ar+"\n"+customerMail)
		if err != nil || res != Forwarded {
			t.Fatalf("%s: got %v %v", ar, res, err)
		}
	}
	// A header another server added is not trusted, as for the label.
	f = newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCRefuse
	if res, err := handleMail(t, f, "Authentication-Results: mx.evil.example; dmarc=fail\n"+customerMail); err != nil || res != Forwarded {
		t.Fatalf("other server: got %v %v", res, err)
	}
}

func TestDMARCHoldKeepsTheMailAndTellsTheOwner(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCHold
	ctx := context.Background()
	res, err := handleMail(t, f, dmarcFail+customerMail)
	if err != nil || res != Held {
		t.Fatalf("got %v %v", res, err)
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("sent %d, want only the note", len(f.sender.out))
	}
	note := f.sender.out[0]
	if note.rcpt != f.relay.cfg.ForwardTo {
		t.Fatalf("note to %q", note.rcpt)
	}
	m := header(t, note.raw)
	if m.Header.Get("Auto-Submitted") != "auto-generated" {
		t.Fatal("note not marked automatic")
	}
	body := string(decodedBody(t, note.raw))
	list, err := f.relay.store.ListQuarantine(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("held %d %v", len(list), err)
	}
	h := list[0]
	if h.Sender != "jane@customer.example" || h.Alias != "support@example.com" || h.Reason != "dmarc" || h.Released {
		t.Fatalf("held %+v", h)
	}
	if !strings.Contains(body, "aliaszero release "+h.ID) || !strings.Contains(body, "jane@customer.example") {
		t.Fatalf("note body %q", body)
	}
	if strings.Contains(body, "ESP32") {
		t.Fatal("the note carries the held mail's text")
	}
	full, err := f.relay.store.Quarantined(ctx, h.ID)
	if err != nil || full.EnvFrom != envFrom || !strings.Contains(string(full.Raw), "ESP32") {
		t.Fatalf("stored %v %+v", err, full)
	}

	// The Worker retrying the same mail finds it held once.
	if res, err := handleMail(t, f, dmarcFail+customerMail); err != nil || res != Dropped {
		t.Fatalf("retry: got %v %v", res, err)
	}
	if list, _ := f.relay.store.ListQuarantine(ctx); len(list) != 1 || len(f.sender.out) != 1 {
		t.Fatalf("retry held %d, sent %d", len(list), len(f.sender.out))
	}

	// Nothing leaves until the owner releases it.
	if n, err := f.relay.ForwardReleased(ctx); n != 0 || err != nil {
		t.Fatalf("unreleased: %d %v", n, err)
	}
	if ok, err := f.relay.store.ReleaseQuarantine(ctx, h.ID); !ok || err != nil {
		t.Fatalf("release %v %v", ok, err)
	}
	if n, err := f.relay.ForwardReleased(ctx); n != 1 || err != nil {
		t.Fatalf("released: %d %v", n, err)
	}
	if len(f.sender.out) != 2 {
		t.Fatalf("sent %d", len(f.sender.out))
	}
	fwd := f.sender.out[1]
	if fwd.rcpt != f.relay.cfg.ForwardTo || !strings.Contains(header(t, fwd.raw).Header.Get("From"), "Unverified") {
		t.Fatalf("forward to %q from %q", fwd.rcpt, header(t, fwd.raw).Header.Get("From"))
	}
	if list, _ := f.relay.store.ListQuarantine(ctx); len(list) != 0 {
		t.Fatal("released mail still held")
	}
	// After the forward the mail is known, so a late retry is a duplicate.
	if res, err := handleMail(t, f, dmarcFail+customerMail); err != nil || res != Dropped || len(f.sender.out) != 2 {
		t.Fatalf("late retry: got %v %v, sent %d", res, err, len(f.sender.out))
	}
}

func TestReleasedMailWaitsOutAnOutage(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCHold
	ctx := context.Background()
	if res, err := handleMail(t, f, dmarcFail+customerMail); err != nil || res != Held {
		t.Fatalf("got %v %v", res, err)
	}
	list, _ := f.relay.store.ListQuarantine(ctx)
	_, _ = f.relay.store.ReleaseQuarantine(ctx, list[0].ID)
	f.sender.err = errors.New("451 4.3.0 try again later")
	if n, _ := f.relay.ForwardReleased(ctx); n != 0 {
		t.Fatalf("left the quarantine during an outage: %d", n)
	}
	if list, _ := f.relay.store.ListQuarantine(ctx); len(list) != 1 {
		t.Fatal("lost during an outage")
	}
	f.sender.err = nil
	if n, err := f.relay.ForwardReleased(ctx); n != 1 || err != nil {
		t.Fatalf("after the outage: %d %v", n, err)
	}
}

func TestDroppedHeldMailIsGone(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCHold
	ctx := context.Background()
	_, _ = handleMail(t, f, dmarcFail+customerMail)
	list, _ := f.relay.store.ListQuarantine(ctx)
	if ok, err := f.relay.store.DropQuarantine(ctx, list[0].ID); !ok || err != nil {
		t.Fatalf("drop %v %v", ok, err)
	}
	if ok, _ := f.relay.store.ReleaseQuarantine(ctx, list[0].ID); ok {
		t.Fatal("released a dropped mail")
	}
}

func TestHeldNotesAreCapped(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCHold
	for i := 0; i < dmarcNoteDailyLimit+3; i++ {
		raw := strings.Replace(dmarcFail+customerMail, "<c1@customer.example>", "<c"+strings.Repeat("x", i+1)+"@customer.example>", 1)
		if res, err := handleMail(t, f, raw); err != nil || res != Held {
			t.Fatalf("%d: got %v %v", i, res, err)
		}
	}
	if len(f.sender.out) != dmarcNoteDailyLimit {
		t.Fatalf("notes %d, want %d", len(f.sender.out), dmarcNoteDailyLimit)
	}
	if f.count(t, eventDMARCHeld) != dmarcNoteDailyLimit+3 {
		t.Fatal("held mail not counted")
	}
}

func decodedBody(t *testing.T, raw []byte) []byte {
	t.Helper()
	b, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(header(t, raw).Body)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Cloudflare adds one Authentication-Results header. A second one with its
// authserv-id came from the sender, so even a "pass" on top is not trusted
// and the mail counts as a DMARC fail.
func TestASecondCloudflareResultHeaderIsAFail(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCRefuse
	forged := dmarcPass + "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=customer.example\n"
	_, err := handleMail(t, f, forged+customerMail)
	var rej Rejected
	if !errors.As(err, &rej) || len(f.sender.out) != 0 {
		t.Fatalf("got %v, sent %d", err, len(f.sender.out))
	}
	// Another server's header below Cloudflare's is fine.
	f = newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCRefuse
	if res, err := handleMail(t, f, dmarcPass+"Authentication-Results: mx.customer.example; dmarc=pass\n"+customerMail); err != nil || res != Forwarded {
		t.Fatalf("other server below: got %v %v", res, err)
	}
}
