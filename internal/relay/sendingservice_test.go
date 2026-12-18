package relay

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
)

// failFirst refuses the first n sends with err, then hands the rest on.
type failFirst struct {
	n    int
	err  error
	next *fakeSender
}

func (f *failFirst) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	if f.n > 0 {
		f.n--
		return f.err
	}
	return f.next.Send(ctx, from, rcpt, raw)
}

// A 535 to AUTH says the relay's own login is wrong, not that the message
// is bad, so the customer's mail must stay temporary and the owner must hear
// about it once.
func TestSendingServiceRefusalStaysTemporary(t *testing.T) {
	f := newFixture(t)
	auth := smtpout.SetupError{Err: fmt.Errorf("smtp auth: %w", &textproto.Error{Code: 535, Msg: "5.7.8 Authentication credentials invalid"})}
	f.relay.send = &failFirst{n: 1, err: auth, next: f.sender}

	_, err := handleMail(t, f, customerMail)
	if !errors.Is(err, ErrSendingService) {
		t.Fatalf("got %v, want ErrSendingService", err)
	}
	var rej Rejected
	if errors.As(err, &rej) {
		t.Fatal("a refusal of the relay itself bounced the customer's mail")
	}
	if len(f.sender.out) != 1 || !strings.Contains(string(f.sender.out[0].raw), "can't send mail right now") {
		t.Fatalf("owner note: %d sent", len(f.sender.out))
	}
	if f.sender.out[0].rcpt != f.relay.cfg.ForwardTo {
		t.Fatalf("note went to %s", f.sender.out[0].rcpt)
	}

	// A second refusal the same day sends no second note.
	f.relay.send = &failFirst{n: 1, err: auth, next: f.sender}
	if _, err := handleMail(t, f, strings.Replace(customerMail, "<c1@", "<c2@", 1)); !errors.Is(err, ErrSendingService) {
		t.Fatalf("second: %v", err)
	}
	if len(f.sender.out) != 1 {
		t.Fatalf("second note sent: %d", len(f.sender.out))
	}
}

// A 5xx to RCPT is still about this message and still bounces.
func TestRecipientRefusalStillBounces(t *testing.T) {
	f := newFixture(t)
	f.sender.err = fmt.Errorf("smtp rcpt: %w", &textproto.Error{Code: 550, Msg: "5.1.1 no such user"})
	_, err := handleMail(t, f, customerMail)
	var rej Rejected
	if !errors.As(err, &rej) {
		t.Fatalf("got %v, want Rejected", err)
	}
}
