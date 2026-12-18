package relay

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// cfReceived is the trace line Cloudflare's MX writes on top of mail it takes
// from the server at ip.
func cfReceived(ip string) string {
	return "Received: from mail.sender.example (mail.sender.example [" + ip + "]) by mx.cloudflare.net with ESMTPS; Mon, 30 Nov 2026 07:00:00 +0000\n"
}

const (
	noAuth  = "Authentication-Results: mx.cloudflare.net; dkim=none; spf=none; dmarc=none\n"
	gmailOK = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=gmail.com; spf=pass smtp.mailfrom=gmail.com; dmarc=pass header.from=gmail.com\n"
)

// One server that sends mail with a new made-up From domain and Reply-To
// each time proves no domain, so the limits count it by the network it
// connects from (M3AAWG: rate limit by connecting IP; Stalwart's RemoteIp
// throttle key). It can't use up the day for customers whose domain checks
// out.
func TestOneServerWithMadeUpDomainsCantUseUpTheDay(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DailySendLimit = 10
	f.relay.cfg.RatePerHour = 1
	f.relay.cfg.DomainRatePerHour = 1
	f.relay.cfg.DMARCFailRatePerHour = 1
	ctx := context.Background()
	forwarded := 0
	for i := 0; i < 12; i++ {
		who := fmt.Sprintf("x%d@made-up-%d.example", i, i)
		extra := noAuth + cfReceived(fmt.Sprintf("198.51.100.%d", 10+i)) + "Reply-To: r" + fmt.Sprint(i) + "@other-" + fmt.Sprint(i) + ".example\n"
		if _, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, fmt.Sprintf("u%d", i), extra)); err == nil {
			forwarded++
		}
	}
	if forwarded != 1 {
		t.Fatalf("one network with made-up domains got %d forwards in an hour, want 1", forwarded)
	}
	if _, err := f.relay.Handle(ctx, "amy@gmail.com", "support@example.com", mailFrom("amy@gmail.com", "g1", gmailOK+cfReceived("203.0.113.5"))); err != nil {
		t.Fatalf("a customer whose domain checks out: %v", err)
	}
}

// Mail that proves no domain gets half of the forwards' daily share, so
// unproven mail from many networks still leaves room for customers whose
// domain checks out.
func TestUnprovenMailHasItsOwnDailyShare(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DailySendLimit = 10 // forwards stop at 8, unproven mail at 4
	ctx := context.Background()
	forwarded := 0
	for i := 0; i < 12; i++ {
		who := fmt.Sprintf("x%d@made-up-%d.example", i, i)
		extra := noAuth + cfReceived(fmt.Sprintf("198.51.%d.10", 100+i))
		_, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, fmt.Sprintf("u%d", i), extra))
		switch {
		case err == nil:
			forwarded++
		case !errors.Is(err, ErrQuota):
			t.Fatalf("unproven mail %d: want ErrQuota once the share is used, got %v", i, err)
		}
	}
	if forwarded != 4 {
		t.Fatalf("unproven mail got %d forwards, want 4", forwarded)
	}
	for i, who := range []string{"amy@gmail.com", "bob@gmail.com", "cat@gmail.com", "dan@gmail.com"} {
		if _, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, fmt.Sprintf("g%d", i), gmailOK+cfReceived("203.0.113.5"))); err != nil {
			t.Fatalf("customer %s whose domain checks out: %v", who, err)
		}
	}
}

// The hourly limit for one customer goes by the From address. A Reply-To
// is the sender's own choice, so changing it on every message does not
// give a new hour.
func TestTheCustomerLimitGoesByTheFromAddress(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 1
	ctx := context.Background()
	if _, err := f.relay.Handle(ctx, "amy@gmail.com", "support@example.com", mailFrom("amy@gmail.com", "a", gmailOK+"Reply-To: one@gmail.com\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(ctx, "amy@gmail.com", "support@example.com", mailFrom("amy@gmail.com", "b", gmailOK+"Reply-To: two@gmail.com\n")); !errors.Is(err, ErrBusy) {
		t.Fatalf("same From with a new Reply-To: want ErrBusy, got %v", err)
	}
}

// Every network shares one hourly count for mail that proves no domain, so
// mail spread over many networks can't pass the per-domain cap.
func TestAllUnprovenMailSharesOneHourlyCount(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DomainRatePerHour = 3
	ctx := context.Background()
	forwarded := 0
	for i := 0; i < 6; i++ {
		who := fmt.Sprintf("x%d@made-up-%d.example", i, i)
		extra := noAuth + cfReceived(fmt.Sprintf("198.51.%d.10", 100+i))
		if _, err := f.relay.Handle(ctx, who, "support@example.com", mailFrom(who, fmt.Sprintf("u%d", i), extra)); err == nil {
			forwarded++
		} else if !errors.Is(err, ErrBusy) {
			t.Fatalf("unproven mail %d: %v", i, err)
		}
	}
	if forwarded != 3 {
		t.Fatalf("unproven mail over many networks got %d forwards, want 3", forwarded)
	}
	if _, err := f.relay.Handle(ctx, "amy@gmail.com", "support@example.com", mailFrom("amy@gmail.com", "g", gmailOK+cfReceived("203.0.113.5"))); err != nil {
		t.Fatalf("a customer whose domain checks out: %v", err)
	}
}

// The network is the /24 for IPv4 and the /64 for IPv6, from Cloudflare's
// own Received line only.
func TestSenderNetIsTheConnectingBlock(t *testing.T) {
	for _, c := range []struct{ head, want string }{
		{cfReceived("198.51.100.77"), "198.51.100.0/24"},
		{cfReceived("IPv6:2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64"},
		{"Received: from x (x [198.51.100.77]) by mx.attacker.example; Mon, 30 Nov 2026 07:00:00 +0000\n", "unknown"},
		{"", "unknown"},
	} {
		msg, err := Parse([]byte(crlf(c.head + "From: x@sender.example\nSubject: s\n\nhi\n")))
		if err != nil {
			t.Fatal(err)
		}
		if got := senderNet(msg); got != c.want {
			t.Fatalf("%q: got %s, want %s", c.head, got, c.want)
		}
	}
}
