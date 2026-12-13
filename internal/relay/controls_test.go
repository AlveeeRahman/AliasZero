package relay

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

func TestDisabledAddressRefusesMail(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.relay.store.SetAliasState(ctx, "Support@Example.com", store.AliasDisabled); err != nil {
		t.Fatal(err)
	}
	_, err := handleMail(t, f, customerMail)
	var rej Rejected
	if !errors.As(err, &rej) || len(f.sender.out) != 0 {
		t.Fatalf("got %v, sent %d", err, len(f.sender.out))
	}
	if f.count(t, eventAliasDisabled) != 1 {
		t.Fatal("not counted")
	}
	// Turned on again, the same mail goes through.
	if err := f.relay.store.SetAliasState(ctx, "support@example.com", store.AliasOn); err != nil {
		t.Fatal(err)
	}
	if res, err := handleMail(t, f, customerMail); err != nil || res != Forwarded {
		t.Fatalf("on again: %v %v", res, err)
	}
}

func TestPausedAddressHoldsMailUntilReleased(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.relay.store.SetAliasState(ctx, "support@example.com", store.AliasPaused); err != nil {
		t.Fatal(err)
	}
	res, err := handleMail(t, f, customerMail)
	if err != nil || res != Held || len(f.sender.out) != 0 {
		t.Fatalf("got %v %v, sent %d (a pause sends no note)", res, err, len(f.sender.out))
	}
	if res, err := handleMail(t, f, customerMail); err != nil || res != Dropped {
		t.Fatalf("retry: %v %v", res, err)
	}
	list, err := f.relay.store.ListQuarantine(ctx)
	if err != nil || len(list) != 1 || list[0].Reason != store.AliasPaused {
		t.Fatalf("held %+v %v", list, err)
	}
	if f.count(t, eventAliasPaused) != 1 {
		t.Fatal("not counted once")
	}
	// Released while the address is still paused, the mail is forwarded,
	// without the Unverified mark, since DMARC did not fail.
	if ok, _ := f.relay.store.ReleaseQuarantine(ctx, list[0].ID); !ok {
		t.Fatal("release")
	}
	if n, err := f.relay.ForwardReleased(ctx); n != 1 || err != nil {
		t.Fatalf("forwarded %d %v", n, err)
	}
	if len(f.sender.out) != 1 || strings.Contains(header(t, f.sender.out[0].raw).Header.Get("From"), "Unverified") {
		t.Fatalf("sent %d", len(f.sender.out))
	}
}

func TestBlockedSenderIsDroppedQuietly(t *testing.T) {
	ctx := context.Background()
	for _, block := range []string{"Jane@Customer.example", "@customer.example", "bounces@sender.example"} {
		f := newFixture(t)
		if _, err := f.relay.store.AddBlock(ctx, block); err != nil {
			t.Fatal(err)
		}
		res, err := handleMail(t, f, customerMail)
		if err != nil || res != Dropped || len(f.sender.out) != 0 {
			t.Fatalf("%s: got %v %v, sent %d", block, res, err, len(f.sender.out))
		}
		if f.count(t, eventBlocked) != 1 {
			t.Fatalf("%s: not counted", block)
		}
		list, _ := f.relay.store.ListBlocks(ctx)
		if len(list) != 1 || list[0].Hits != 1 {
			t.Fatalf("%s: %+v", block, list)
		}
	}
	// A Reply-To the customer set is checked too.
	f := newFixture(t)
	_, _ = f.relay.store.AddBlock(ctx, "@other.example")
	if res, _ := handleMail(t, f, "Reply-To: jane@other.example\n"+customerMail); res != Dropped {
		t.Fatalf("Reply-To: %v", res)
	}
	// Another domain, or a domain that only ends the same way, is not blocked.
	f = newFixture(t)
	_, _ = f.relay.store.AddBlock(ctx, "@stomer.example")
	_, _ = f.relay.store.AddBlock(ctx, "john@customer.example")
	if res, err := handleMail(t, f, customerMail); err != nil || res != Forwarded {
		t.Fatalf("not blocked: %v %v", res, err)
	}
}
