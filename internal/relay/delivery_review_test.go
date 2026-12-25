package relay

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// fixtureWithDB is newFixture with the relay's store on a database file the
// test can also open itself, to make one store call fail.
func fixtureWithDB(t *testing.T) (*fixture, *sql.DB) {
	t.Helper()
	f := newFixture(t)
	key, _ := seal.ParseKey(seal.NewKeyHex())
	sl, err := seal.New(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "fail.db")
	st, err := store.Open(path, sl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f.relay.store = st
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return f, db
}

// An event whose handling fails after it was marked as seen is forgotten
// again, so the provider's retry after the error answer is handled instead
// of being dropped as a repeat.
func TestAFailedDeliveryEventIsHandledOnTheRetry(t *testing.T) {
	f, db := fixtureWithDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TRIGGER fail_suppress BEFORE INSERT ON suppressed BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	ev := bounce("jane@customer.example")
	if err := f.relay.HandleDeliveryEvent(ctx, "resend:evt_1", ev); err == nil {
		t.Fatal("the failed suppress was not reported")
	}
	if _, err := f.relay.store.Suppressed(ctx, "jane@customer.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stopped although the write failed: %v", err)
	}
	if _, err := db.Exec(`DROP TRIGGER fail_suppress`); err != nil {
		t.Fatal(err)
	}
	if err := f.relay.HandleDeliveryEvent(ctx, "resend:evt_1", ev); err != nil {
		t.Fatal(err)
	}
	if s, err := f.relay.store.Suppressed(ctx, "jane@customer.example"); err != nil || s.Reason != store.SuppressBounced {
		t.Fatalf("the retry did not stop the address: %+v %v", s, err)
	}
	// Handled once it worked: a third copy is a repeat.
	before := len(f.sender.out)
	if err := f.relay.HandleDeliveryEvent(ctx, "resend:evt_1", ev); err != nil || len(f.sender.out) != before {
		t.Fatalf("repeat: %v, %d new mails", err, len(f.sender.out)-before)
	}
}

// A provider can report the domain in A-label form while the conversation
// holds the U-label, or the other way round. Both name one address.
func TestAStopMatchesBothFormsOfAnInternationalDomain(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	ev := DeliveryEvent{Kind: EventBounced, Permanent: true, From: "support@example.com", To: []string{"jane@xn--bcher-kva.example"}}
	if err := f.relay.HandleDeliveryEvent(ctx, "postmark:idn1", ev); err != nil {
		t.Fatal(err)
	}
	if err := f.relay.refuseSuppressed(ctx, "Jane@bücher.example"); err == nil {
		t.Fatal("the U-label form was not found stopped")
	}
	if err := f.relay.refuseSuppressed(ctx, "jane@xn--bcher-kva.example"); err == nil {
		t.Fatal("the A-label form was not found stopped")
	}
	// The row is written as the event gave it, so 2.2.1 reads it the same.
	if _, err := f.relay.store.Suppressed(ctx, "jane@bücher.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a second row was written: %v", err)
	}

	// A second event in the other form changes nothing and sends no note.
	before := len(f.sender.out)
	ev.To = []string{"jane@bücher.example"}
	if err := f.relay.HandleDeliveryEvent(ctx, "postmark:idn2", ev); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.out) != before {
		t.Fatal("the same address in its other form was stopped again")
	}
}

// An owner mailbox on an international domain is known in either form, so
// an event on it never stops it.
func TestAnOwnerMailboxIsKnownInEitherFormOfItsDomain(t *testing.T) {
	f := newFixtureAt(t, "owner@bücher.example", "xn--bcher-kva.example", "s1")
	ctx := context.Background()
	if err := f.relay.HandleDeliveryEvent(ctx, "sendgrid:o1", bounce("owner@xn--bcher-kva.example")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.store.Suppressed(ctx, "owner@xn--bcher-kva.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the owner's mailbox was stopped")
	}
	fl, err := f.relay.store.ListFailures(ctx, 10)
	if err != nil || len(fl) != 1 {
		t.Fatalf("failures %+v %v", fl, err)
	}
}

// Each kind of event on the owner's own mailbox gets its own line in
// aliaszero failures.
func TestEventsOnTheOwnersMailboxSayWhatHappened(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for i, kind := range []string{EventBounced, EventComplained, EventSuppressed} {
		ev := DeliveryEvent{Kind: kind, Permanent: true, From: "support@example.com", To: []string{"owner@gmail.example"}}
		if err := f.relay.HandleDeliveryEvent(ctx, "postmark:k"+string(rune('0'+i)), ev); err != nil {
			t.Fatal(err)
		}
	}
	fl, err := f.relay.store.ListFailures(ctx, 10)
	if err != nil || len(fl) != 3 {
		t.Fatalf("failures %+v %v", fl, err)
	}
	want := map[string]bool{
		"the sending service says a mail to your own mailbox was not delivered":                        false,
		"the sending service says a mail to your own mailbox was reported as spam by your own mailbox": false,
		"the sending service says it stopped sending to your own mailbox":                              false,
	}
	for _, x := range fl {
		if _, ok := want[x.Reason]; !ok {
			t.Errorf("unexpected line %q", x.Reason)
		}
		want[x.Reason] = true
	}
	for line, seen := range want {
		if !seen {
			t.Errorf("missing line %q", line)
		}
	}
}

// With BackgroundNotes the event is recorded before HandleDeliveryEvent
// returns, and the note follows. WaitNotes waits for it.
func TestNotesCanGoOutInTheBackground(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.BackgroundNotes = true
	ctx := context.Background()
	before := len(f.sender.out)
	if err := f.relay.HandleDeliveryEvent(ctx, "resend:bg1", bounce("jane@customer.example", "dan@dan.example")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.store.Suppressed(ctx, "jane@customer.example"); err != nil {
		t.Fatalf("not stopped before the answer: %v", err)
	}
	f.relay.WaitNotes(ctx)
	f.sender.mu.Lock()
	n := len(f.sender.out) - before
	f.sender.mu.Unlock()
	if n != 2 {
		t.Fatalf("want two notes, got %d", n)
	}
}

// Only ids AliasZero made name a conversation. The id a customer chose,
// which the store knows the forward by, never does, even when the customer
// made it look like one of AliasZero's own.
func TestAnEventFindsItsMailOnlyByAnIDAliasZeroMade(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	chosen := "<0123456789abcdef0123456789abcdef@example.com>"
	if _, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(strings.Replace(customerMail, "<c1@customer.example>", chosen, 1)))); err != nil {
		t.Fatal(err)
	}
	fwd := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Message-Id")
	for _, id := range []string{chosen, "<c1@customer.example>"} {
		if got := f.relay.eventFrom(ctx, id); got != "" {
			t.Errorf("%s names %q", id, got)
		}
	}
	if got := f.relay.eventFrom(ctx, fwd); !strings.Contains(got, "support@example.com") {
		t.Fatalf("the forward's own id %s names %q", fwd, got)
	}
}
