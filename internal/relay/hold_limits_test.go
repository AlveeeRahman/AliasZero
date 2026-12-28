package relay

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// Held mail counts against the sender's hourly limit, as forwarded mail
// does, so a sender can't fill the quarantine faster than it could get mail
// forwarded.
func TestHeldMailCountsAgainstTheHourlyLimit(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCHold
	f.relay.cfg.RatePerHour = 2
	held, busy := 0, 0
	for i := 0; i < 5; i++ {
		raw := strings.Replace(dmarcFail+customerMail, "<c1@customer.example>", fmt.Sprintf("<held-%d@customer.example>", i), 1)
		res, err := handleMail(t, f, raw)
		switch {
		case err == nil && res == Held:
			held++
		case errors.Is(err, ErrBusy):
			busy++
		default:
			t.Fatalf("mail %d: got %v %v", i, res, err)
		}
	}
	if held != 2 || busy != 3 {
		t.Fatalf("held %d, busy %d, want 2 and 3", held, busy)
	}
}

// A full quarantine asks the sender to try again later instead of holding
// more, so the mail waits at the sending server and nothing is lost.
func TestFullQuarantineAsksTheSenderToRetry(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCHold
	f.relay.cfg.RatePerHour = 0
	f.relay.cfg.DomainRatePerHour = 0
	f.relay.cfg.DMARCFailRatePerHour = 0
	ctx := t.Context()
	for i := 0; i < store.QuarantineMaxMails; i++ {
		if _, _, err := f.relay.store.Quarantine(ctx, fmt.Sprintf("filler-%d", i), store.Held{Alias: "support@example.com", Sender: "x@customer.example", Raw: []byte("x"), Reason: "dmarc"}); err != nil {
			t.Fatalf("filler %d: %v", i, err)
		}
	}
	if _, err := handleMail(t, f, dmarcFail+customerMail); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v, want ErrBusy", err)
	}
}
