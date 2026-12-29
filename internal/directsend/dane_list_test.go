package directsend

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// deadResolver is a loopback port with nothing on it.
func deadResolver(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	return addr
}

// The next resolver in the list is asked when one is down or answers
// SERVFAIL. An answer without the AD bit is final, so a non-validating
// resolver is never skipped over to get a validated answer.
func TestDANEAsksTheNextResolver(t *testing.T) {
	ctx := context.Background()
	rec := append([]byte{3, 1, 1}, make([]byte, 32)...)
	good := fakeResolver(t, true, dnsmessage.RCodeSuccess, rec)
	servfail := fakeResolver(t, true, dnsmessage.RCodeServerFailure, nil)
	plain := fakeResolver(t, false, dnsmessage.RCodeSuccess, rec)

	d := &DANE{Resolver: deadResolver(t) + "," + good, Timeout: time.Second}
	if recs, ad, err := d.Lookup(ctx, "mx.example.org"); err != nil || !ad || len(recs) != 1 {
		t.Fatalf("first resolver down: %v %v %v", recs, ad, err)
	}
	d = &DANE{Resolver: servfail + "," + good, Timeout: time.Second}
	if ok, err := d.SecureMX(ctx, "example.org"); err != nil || !ok {
		t.Fatalf("first resolver SERVFAIL: %v %v", ok, err)
	}
	d = &DANE{Resolver: servfail + "," + servfail, Timeout: time.Second}
	if _, err := d.SecureMX(ctx, "example.org"); err == nil {
		t.Fatal("SERVFAIL from every resolver must stay a temporary failure")
	}
	d = &DANE{Resolver: plain + "," + good, Timeout: time.Second}
	if _, ad, err := d.Lookup(ctx, "mx.example.org"); err != nil || ad {
		t.Fatalf("an answer without AD must be final: %v %v", ad, err)
	}
	// A forged answer gets SERVFAIL from a validating resolver, and a
	// resolver that does not validate can't overrule it.
	d = &DANE{Resolver: servfail + "," + plain, Timeout: time.Second}
	if _, _, err := d.Lookup(ctx, "mx.example.org"); err == nil {
		t.Fatal("SERVFAIL, then an answer without AD, must stay a failure")
	}
	if _, err := d.SecureMX(ctx, "example.org"); err == nil {
		t.Fatal("SecureMX: SERVFAIL, then an answer without AD, must stay a failure")
	}
	d = &DANE{Resolver: servfail + "," + deadResolver(t), Timeout: time.Second}
	if _, _, err := d.Lookup(ctx, "mx.example.org"); err == nil {
		t.Fatal("SERVFAIL, then no answer, must stay a failure")
	}
	// Down, then an answer without AD: an unsigned zone, which a working
	// validating resolver also answers that way.
	d = &DANE{Resolver: deadResolver(t) + "," + plain, Timeout: time.Second}
	if _, ad, err := d.Lookup(ctx, "mx.example.org"); err != nil || ad {
		t.Fatalf("down, then unsigned: %v %v", ad, err)
	}
	d = &DANE{Resolver: deadResolver(t) + "," + deadResolver(t), Timeout: time.Second}
	if _, _, err := d.Lookup(ctx, "mx.example.org"); err == nil {
		t.Fatal("every resolver down must be an error")
	}
}
