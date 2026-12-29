package relay

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"testing"
)

// A different mail that reuses a refused mail's Message-ID, envelope sender
// and From is forwarded as a new mail, and must not remove the refused
// mail's safe copy. A retry of the refused mail itself still does.
func TestAnotherMailWithTheSameIDKeepsTheSafeCopy(t *testing.T) {
	f := newFixture(t)
	safe := &fakeSafe{}
	f.relay.cfg.Safe = safe
	ctx := context.Background()
	a := []byte(crlf(customerMail))
	f.sender.err = fmt.Errorf("smtp data: %w", &textproto.Error{Code: 554, Msg: "5.6.1 refused"})
	if _, err := f.relay.Handle(ctx, envFrom, "support@example.com", a); !errors.As(err, new(Rejected)) {
		t.Fatalf("want refusal, got %v", err)
	}
	if len(safe.saved) != 1 {
		t.Fatalf("%d copies", len(safe.saved))
	}
	f.sender.err = nil
	b := []byte(strings.Replace(crlf(customerMail), "\r\n\r\n", "\r\n\r\nSomething else entirely\r\n", 1))
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", b); err != nil || res != Forwarded {
		t.Fatalf("second mail: %v %v", res, err)
	}
	for _, k := range safe.delivered {
		if k == safe.keys[0] {
			t.Fatal("another mail removed the refused mail's safe copy")
		}
	}
	if res, err := f.relay.Handle(ctx, envFrom, "support@example.com", a); err != nil || res != Forwarded {
		t.Fatalf("retry: %v %v", res, err)
	}
	if n := len(safe.delivered); n == 0 || safe.delivered[n-1] != safe.keys[0] {
		t.Fatalf("the retry of the refused mail did not remove its copy: %q", safe.delivered)
	}
}
