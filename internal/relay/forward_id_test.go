package relay

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// The owner's mail app answers the forward's own id. The reply that goes out
// must still answer the id the customer knows.
func TestReplyToTheForwardsOwnIDAnswersTheCustomersID(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	fwdID := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Message-Id")
	raw := strings.Replace(ownerReply(token), "In-Reply-To: <c1@customer.example>\r\nReferences: <c1@customer.example>",
		"In-Reply-To: "+fwdID+"\r\nReferences: "+fwdID, 1)
	if _, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, raw)); err != nil {
		t.Fatal(err)
	}
	m := header(t, f.sender.out[len(f.sender.out)-1].raw)
	if got := m.Header.Get("In-Reply-To"); got != "<c1@customer.example>" {
		t.Fatalf("In-Reply-To %q, want the customer's id", got)
	}
	if strings.Contains(m.Header.Get("References"), fwdID) {
		t.Fatalf("the forward's own id reached the customer: %q", m.Header.Get("References"))
	}
}

// A bounce of a forward to the owner quotes the customer's id. It must not
// be taken for a bounce of a mail sent for the owner.
func TestForwardIsNotAnOwnerSentMail(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	if _, err := f.relay.store.OwnerSentThread(context.Background(), "<c1@customer.example>"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("forward matched as owner-sent: %v", err)
	}
	fwdID := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Message-Id")
	if _, err := f.relay.store.OwnerSentThread(context.Background(), fwdID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("forward's own id matched as owner-sent: %v", err)
	}
	if _, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	outID := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Message-Id")
	if got, err := f.relay.store.OwnerSentThread(context.Background(), outID); err != nil || got != token {
		t.Fatalf("owner reply not found as owner-sent: %q %v", got, err)
	}
}

// A failed send leaves no conversation and no record, so the retry is
// forwarded and is not taken for a duplicate.
func TestFailedForwardLeavesNothingBehind(t *testing.T) {
	f := newFixture(t)
	f.sender.err = errors.New("451 4.3.0 try later")
	raw := []byte(crlf(customerMail))
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err == nil {
		t.Fatal("failed send reported as sent")
	}
	if list, err := f.relay.store.List(context.Background(), 10); err != nil || len(list) != 0 {
		t.Fatalf("failed forward left %d conversations: %v", len(list), err)
	}
	f.sender.err = nil
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw)
	if err != nil || res != Forwarded || len(f.sender.out) != 1 {
		t.Fatalf("retry: %v %v, %d sent", res, err, len(f.sender.out))
	}
}

// A try that died during the send leaves its rows pending. The next try
// forwards again, and once that is sent a further retry is a duplicate.
func TestPendingForwardIsSentAgainThenDeduped(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stale := &store.Thread{Token: "staletokenstaletoken", Alias: "Example Support <support@example.com>", CustomerName: "Jane", CustomerAddr: "jane@customer.example"}
	ids := []store.ForwardID{{Key: "support@example.com <c1@customer.example>", Outward: "<c1@customer.example>"}}
	if err := f.relay.store.ReserveForward(ctx, stale, stale.Token, ids); err != nil {
		t.Fatal(err)
	}
	raw := []byte(crlf(customerMail))
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", raw); err != nil || res != Forwarded {
		t.Fatalf("after a dead try: %v %v", res, err)
	}
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", raw); err != nil || res != Dropped || len(f.sender.out) != 1 {
		t.Fatalf("retry after the send: %v %v, %d sent", res, err, len(f.sender.out))
	}
}
