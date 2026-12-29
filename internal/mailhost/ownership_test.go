package mailhost

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// recheckDays runs the daily check n times, a day apart.
func recheckDays(t *testing.T, f *panelFixture, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		f.clock = f.clock.Add(RecheckEvery + time.Minute)
		if _, err := f.p.Recheck(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// A domain proven once does not stay proven forever. When its ownership
// record has been gone for OwnerMissLimit daily checks in a row, the domain
// is released: the customer and the operator are told, and an account that
// now controls the domain's DNS can prove it. Nothing is deleted on the
// mail server, and the new claimant isn't given the domain there while the
// earlier account's mailboxes are still on it.
func TestADomainWhoseOwnershipRecordStaysGoneIsReleased(t *testing.T) {
	f := newPanel(t)
	var logs bytes.Buffer
	f.p.Log = slog.New(slog.NewTextHandler(&logs, nil))
	base := readyDomain(t, f)
	ctx := context.Background()
	pw := url.Values{"local": {"jane"}, "password": {"a-long-password"}, "password2": {"a-long-password"}}
	if code, _ := f.post(base+"/domains/example.test/mailboxes", pw); code != 200 {
		t.Fatalf("mailbox: %d", code)
	}
	delete(f.dns.txt, VerifyName("example.test"))

	recheckDays(t, f, OwnerMissLimit-1)
	d, _ := f.store.Domain(ctx, 1, "example.test")
	if d.ProvenAt.IsZero() {
		t.Fatal("released before the limit")
	}
	if page := f.get(base); !strings.Contains(page, "ownership record is missing") {
		t.Fatalf("customer not told the ownership record is missing:\n%s", page)
	}

	recheckDays(t, f, 1)
	d, _ = f.store.Domain(ctx, 1, "example.test")
	if !d.ProvenAt.IsZero() || d.LostAt.IsZero() {
		t.Fatalf("not released after %d checks: %+v", OwnerMissLimit, d)
	}
	if !strings.Contains(logs.String(), "released") {
		t.Fatalf("operator not told:\n%s", logs.String())
	}
	page := f.get(base)
	if !strings.Contains(page, "no longer proven") {
		t.Fatalf("customer not told the domain was released:\n%s", page)
	}
	if mb, _ := f.store.Mailboxes(ctx, d.ID); len(mb) != 1 || len(f.be.mailboxes) != 1 {
		t.Fatal("mailboxes were removed")
	}
	pw2 := url.Values{"local": {"joe"}, "password": {"a-long-password"}, "password2": {"a-long-password"}}
	if code, _ := f.post(base+"/domains/example.test/mailboxes", pw2); code != 400 {
		t.Fatalf("a released domain took a new mailbox: %d", code)
	}

	// The domain's new owner proves it. Their ownership counts, but the
	// mail server isn't shared with the earlier account's mailboxes.
	newOwner, err := f.store.AddCustomer(ctx, "New owner", 1, 2, 100)
	if err != nil {
		t.Fatal(err)
	}
	nb := "/c/" + newOwner
	if code, body := f.post(nb+"/domains", url.Values{"domain": {"example.test"}}); code != 200 || strings.Contains(body, "already") {
		t.Fatalf("new owner refused: %d", code)
	}
	nc, _ := f.store.CustomerByToken(ctx, newOwner)
	nd, _ := f.store.Domain(ctx, nc.ID, "example.test")
	f.dns.txt[VerifyName("example.test")] = []string{VerifyValue(nd.VerifyToken)}
	_, body := f.post(nb+"/domains/example.test/check", nil)
	if !strings.Contains(body, "being moved") {
		t.Fatalf("new owner's check:\n%s", body)
	}
	if nd, _ = f.store.Domain(ctx, nc.ID, "example.test"); nd.ProvenAt.IsZero() || nd.BackendID != "" {
		t.Fatalf("new owner: proven %v, given the shared mail server domain %q", nd.ProvenAt, nd.BackendID)
	}
	// The earlier owner can't take it back now.
	if _, body := f.post(base+"/domains/example.test/check", nil); strings.Contains(body, "Everything is in place") {
		t.Fatal("earlier owner re-proved a domain someone else now holds")
	}

	// Once the operator has moved the old mailboxes off the mail server and
	// released the earlier records, the new owner carries on.
	if n, err := f.store.DropReleased(ctx, "example.test"); err != nil || n != 1 {
		t.Fatalf("drop released: %d %v", n, err)
	}
	delete(f.be.domains, "example.test")
	if _, body := f.post(nb+"/domains/example.test/check", nil); !strings.Contains(body, "Some records are missing") && !strings.Contains(body, "Everything is in place") {
		t.Fatalf("new owner after the release:\n%s", body)
	}
	if n, _ := f.store.DropReleased(ctx, "example.test"); n != 0 {
		t.Fatal("dropped a domain that wasn't released")
	}
}

// One missing answer, or a few, is not enough: the count starts again when
// the record is back, and a failed lookup counts for nothing.
func TestAnOwnershipRecordBackInTimeKeepsTheDomain(t *testing.T) {
	f := newPanel(t)
	readyDomain(t, f)
	ctx := context.Background()
	rec := f.dns.txt[VerifyName("example.test")]
	delete(f.dns.txt, VerifyName("example.test"))
	recheckDays(t, f, OwnerMissLimit-1)
	f.dns.txt[VerifyName("example.test")] = rec
	recheckDays(t, f, 1)
	delete(f.dns.txt, VerifyName("example.test"))
	recheckDays(t, f, OwnerMissLimit-1)
	f.p.Resolver = &failVerifyDNS{fakeDNS: f.dns}
	recheckDays(t, f, 3)
	if d, _ := f.store.Domain(ctx, 1, "example.test"); d.ProvenAt.IsZero() {
		t.Fatal("released although the record came back and later lookups failed")
	}
}

type failVerifyDNS struct{ *fakeDNS }

func (f *failVerifyDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	if strings.HasPrefix(n, "_aliaszero-verify.") {
		return nil, &net.DNSError{Err: "server misbehaving", Name: n, IsTemporary: true}
	}
	return f.fakeDNS.LookupTXT(context.Background(), n)
}

// The release driven end to end on a fake clock, a day per check: the
// domain stays proven through OwnerMissLimit-1 missed checks and is
// released on the next, and at no point does AliasZero touch the mail
// server. Stalwart delivers by its own list of domains and accounts, and
// the Backend has no call that removes or turns off either, so mail to the
// released domain keeps reaching the earlier account's mailboxes, and they
// can still sign in and send, for as long as the domain's MX points at this
// server. The operator is told, and decides: move the mailboxes to the new
// owner or remove them in Stalwart, then run `aliaszero mailhost release`.
func TestMailToAReleasedDomainStillReachesTheOldMailboxes(t *testing.T) {
	f := newPanel(t)
	var logs bytes.Buffer
	f.p.Log = slog.New(slog.NewTextHandler(&logs, nil))
	base := readyDomain(t, f)
	ctx := context.Background()
	pw := url.Values{"local": {"jane"}, "password": {"a-long-password"}, "password2": {"a-long-password"}}
	if code, _ := f.post(base+"/domains/example.test/mailboxes", pw); code != 200 {
		t.Fatalf("mailbox: %d", code)
	}
	serverDomain := f.be.domains["example.test"]
	serverBoxes := len(f.be.mailboxes)
	start := f.clock
	delete(f.dns.txt, VerifyName("example.test"))

	for day := 1; day <= OwnerMissLimit; day++ {
		recheckDays(t, f, 1)
		d, _ := f.store.Domain(ctx, 1, "example.test")
		if released := d.ProvenAt.IsZero(); released != (day == OwnerMissLimit) {
			t.Fatalf("day %d: released=%v", day, released)
		}
		if f.be.domains["example.test"] != serverDomain || len(f.be.mailboxes) != serverBoxes {
			t.Fatalf("day %d: the mail server's domain or mailboxes changed: %v %v", day, f.be.domains, f.be.mailboxes)
		}
	}
	if days := f.clock.Sub(start).Hours() / 24; days < float64(OwnerMissLimit) {
		t.Fatalf("released after %.1f days", days)
	}
	d, _ := f.store.Domain(ctx, 1, "example.test")
	if d.BackendID != serverDomain {
		t.Fatalf("the released domain lost its link to the mail server's domain: %q", d.BackendID)
	}
	if mb, _ := f.store.Mailboxes(ctx, d.ID); len(mb) != 1 {
		t.Fatal("the earlier mailbox is gone from AliasZero's records")
	}
	if !strings.Contains(logs.String(), "its mailboxes are still on the mail server") {
		t.Fatalf("operator not told the mailboxes still take mail:\n%s", logs.String())
	}
}
