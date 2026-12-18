package relay

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func withReceived(n int, extra string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString("Received: from hop.example by mx.example; Mon, 30 Nov 2026 07:00:00 +0000\n")
	}
	b.WriteString(extra)
	b.WriteString(customerMail)
	return crlf(b.String())
}

// Two forwarders pointed at each other pass one message back and forth.
// Each forward is a new message, so the Received count alone starts again
// at one: the hop count goes with the forward and the relay stops the loop
// above 100 hops (RFC 5321 section 6.3).
func TestForwardingLoopIsStopped(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"101 Received lines", withReceived(101, "")},
		{"hop count carried by an earlier forward", withReceived(2, "X-AliasZero-Hops: 99\n")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			_, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(c.raw))
			var rej Rejected
			if !errors.As(err, &rej) || len(f.sender.out) != 0 {
				t.Fatalf("got %v, sent %d", err, len(f.sender.out))
			}
		})
	}
}

func TestForwardCarriesTheHopCount(t *testing.T) {
	f := newFixture(t)
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(withReceived(3, "X-AliasZero-Hops: 4\n")))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	if got := header(t, f.sender.out[0].raw).Header.Get("X-AliasZero-Hops"); got != "7" {
		t.Fatalf("X-AliasZero-Hops %q, want 7", got)
	}
}

// A message with 100 hops is still delivered: RFC 5321 section 6.3 asks for a
// threshold of at least 100.
func TestHundredHopsIsNotALoop(t *testing.T) {
	f := newFixture(t)
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(withReceived(60, "X-AliasZero-Hops: 40\n")))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
}
