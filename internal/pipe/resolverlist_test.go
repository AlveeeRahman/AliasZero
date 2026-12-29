package pipe

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func deadDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	return addr
}

// With the first DNS checker down, the second one answers, so mail to a
// domain that runs the pipe keeps moving.
func TestSecondResolverKeepsThePipeGoing(t *testing.T) {
	ctx := context.Background()
	name := TLSAName("line.b.example", 7443)
	d := &DNSSEC{Server: deadDNS(t) + "," + fakeDNS(t, true, dnsmessage.RCodeNameError), Timeout: time.Second}
	if got, err := d.Pins(ctx, name); err != nil || len(got) != 0 {
		t.Fatalf("first down: %v %v", got, err)
	}
	d = &DNSSEC{Server: fakeDNS(t, true, dnsmessage.RCodeServerFailure) + "," + fakeDNS(t, true, dnsmessage.RCodeNameError), Timeout: time.Second}
	if got, err := d.Pins(ctx, name); err != nil || len(got) != 0 {
		t.Fatalf("first SERVFAIL: %v %v", got, err)
	}
	// An answer without the AD bit is final: the next resolver is not asked
	// for a validated one.
	d = &DNSSEC{Server: fakeDNS(t, false, dnsmessage.RCodeNameError) + "," + fakeDNS(t, true, dnsmessage.RCodeNameError), Timeout: time.Second}
	if _, err := d.Pins(ctx, name); !errors.Is(err, ErrInsecure) {
		t.Fatalf("unvalidated first answer: %v", err)
	}
	// A validating resolver gives SERVFAIL for a forged answer. A later
	// resolver that answers without validating can't turn that into "no
	// DANE": the SERVFAIL stands, so the mail waits.
	d = &DNSSEC{Server: fakeDNS(t, true, dnsmessage.RCodeServerFailure) + "," + fakeDNS(t, false, dnsmessage.RCodeNameError), Timeout: time.Second}
	if _, err := d.Pins(ctx, name); err == nil || errors.Is(err, ErrInsecure) {
		t.Fatalf("SERVFAIL, then an answer without AD: %v", err)
	}
	d = &DNSSEC{Server: fakeDNS(t, true, dnsmessage.RCodeServerFailure) + "," + deadDNS(t), Timeout: time.Second}
	if _, err := d.Pins(ctx, name); err == nil || errors.Is(err, ErrInsecure) {
		t.Fatalf("SERVFAIL, then no answer: %v", err)
	}
	// Every one down: an error, so mail to a policy domain waits.
	d = &DNSSEC{Server: deadDNS(t) + "," + deadDNS(t), Timeout: time.Second}
	if _, err := d.Pins(ctx, name); err == nil {
		t.Fatal("every resolver down must be an error")
	}
}
