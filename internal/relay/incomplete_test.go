package relay

import (
	"context"
	"errors"
	"testing"
)

// A header line with no colon stops Go's header reader, so the lines after
// it, here a second From, are never seen by the relay. Cloudflare may read
// past it. Customer mail whose header could not be read whole is refused, so
// the relay never decides on a header it read only in part.
func TestCustomerMailWithABrokenHeaderLineIsRefused(t *testing.T) {
	f := newFixture(t)
	raw := crlf(`From: Jane Doe <jane@customer.example>
To: support@example.com
Subject: Question
Date: Mon, 30 Nov 2026 07:00:00 +0000
Message-ID: <broken1@customer.example>
this line has no colon
From: Someone Else <else@other.example>

Hello
`)
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(raw))
	var rej Rejected
	if !errors.As(err, &rej) {
		t.Fatalf("got %v %v, want a refusal", res, err)
	}
	if len(f.sender.out) != 0 {
		t.Fatalf("forwarded %d messages", len(f.sender.out))
	}
}
