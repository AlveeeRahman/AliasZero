package relay

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// mailFrom builds a customer message from addr at a fresh Message-ID.
func mailFrom(addr, id, extra string) []byte {
	m := strings.Replace(crlf(customerMail), "jane@customer.example", addr, 1)
	m = strings.Replace(m, "<c1@customer.example>", "<"+id+"@customer.example>", 1)
	return []byte(crlf(extra) + m)
}

func TestManyAddressesAtOneDomainShareTheDomainLimit(t *testing.T) {
	pass := func(d string) string {
		return "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=" + d + "; spf=pass smtp.mailfrom=" + d + "; dmarc=pass header.from=" + d + "\n"
	}
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	f.relay.cfg.DomainRatePerHour = 2
	for i, who := range []string{"a@bulk.example", "b@bulk.example"} {
		if _, err := f.relay.Handle(context.Background(), who, "support@example.com", mailFrom(who, string(rune('a'+i)), pass("bulk.example"))); err != nil {
			t.Fatalf("%s: %v", who, err)
		}
	}
	// A third address at the same domain is held back for an hour.
	if _, err := f.relay.Handle(context.Background(), "c@bulk.example", "support@example.com", mailFrom("c@bulk.example", "c", pass("bulk.example"))); !errors.Is(err, ErrBusy) {
		t.Fatalf("third address at one domain: want ErrBusy, got %v", err)
	}
	// Another domain has its own count.
	if _, err := f.relay.Handle(context.Background(), "d@other.example", "support@example.com", mailFrom("d@other.example", "d", pass("other.example"))); err != nil {
		t.Fatalf("other domain: %v", err)
	}
}

func TestDMARCFailMailHasTheLowerDomainLimit(t *testing.T) {
	const fail = "Authentication-Results: mx.cloudflare.net; dkim=none; spf=fail smtp.mailfrom=bulk.example; dmarc=fail (p=none) header.from=bulk.example\n"
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	f.relay.cfg.DomainRatePerHour = 10
	f.relay.cfg.DMARCFailRatePerHour = 1
	if _, err := f.relay.Handle(context.Background(), "a@bulk.example", "support@example.com", mailFrom("a@bulk.example", "a", fail)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(context.Background(), "b@bulk.example", "support@example.com", mailFrom("b@bulk.example", "b", fail)); !errors.Is(err, ErrBusy) {
		t.Fatalf("second DMARC-fail message: want ErrBusy, got %v", err)
	}
	// Mail from the same domain that passes is still under the wider limit.
	const pass = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=bulk.example; spf=pass smtp.mailfrom=bulk.example; dmarc=pass header.from=bulk.example\n"
	if _, err := f.relay.Handle(context.Background(), "c@bulk.example", "support@example.com", mailFrom("c@bulk.example", "c", pass)); err != nil {
		t.Fatalf("passing mail from the same domain: %v", err)
	}
}

func TestZeroTurnsTheDomainLimitsOff(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	for i := 0; i < 4; i++ {
		who := string(rune('a'+i)) + "@bulk.example"
		if _, err := f.relay.Handle(context.Background(), who, "support@example.com", mailFrom(who, string(rune('a'+i)), "")); err != nil {
			t.Fatalf("%s: %v", who, err)
		}
	}
}

// A sender that passes DMARC on its own domain but names gmail.com as the
// envelope sender must count against its own domain, never gmail.com's.
// Otherwise one sender could use up the hour for every Gmail customer.
func TestASpoofedEnvelopeDomainDoesNotUseUpThatDomainsHour(t *testing.T) {
	const spoof = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=attacker.example; spf=fail smtp.mailfrom=gmail.com; dmarc=pass header.from=attacker.example\n"
	const gmail = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=gmail.com; spf=pass smtp.mailfrom=gmail.com; dmarc=pass header.from=gmail.com\n"
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	f.relay.cfg.DomainRatePerHour = 2
	for i, who := range []string{"a@attacker.example", "b@attacker.example"} {
		if _, err := f.relay.Handle(context.Background(), "x@gmail.com", "support@example.com", mailFrom(who, "s"+string(rune('a'+i)), spoof)); err != nil {
			t.Fatalf("spoof %d: %v", i, err)
		}
	}
	// The sender's own domain is now at its limit.
	if _, err := f.relay.Handle(context.Background(), "x@gmail.com", "support@example.com", mailFrom("c@attacker.example", "sc", spoof)); !errors.Is(err, ErrBusy) {
		t.Fatalf("third spoof: want ErrBusy on the sender's own domain, got %v", err)
	}
	// Real Gmail customers still have their whole hour.
	for i, who := range []string{"amy@gmail.com", "bob@gmail.com"} {
		if _, err := f.relay.Handle(context.Background(), who, "support@example.com", mailFrom(who, "g"+string(rune('a'+i)), gmail)); err != nil {
			t.Fatalf("real gmail customer %s: %v", who, err)
		}
	}
}

// Mail that proves no domain counts apart from mail that does, so forged
// mail naming a domain can't use up the hour of that domain's real senders.
func TestUnprovenMailHasItsOwnCount(t *testing.T) {
	const forged = "Authentication-Results: mx.cloudflare.net; dkim=none; spf=none smtp.mailfrom=gmail.com; dmarc=fail (p=none) header.from=gmail.com\n"
	const gmail = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=gmail.com; spf=pass smtp.mailfrom=gmail.com; dmarc=pass header.from=gmail.com\n"
	f := newFixture(t)
	f.relay.cfg.RatePerHour = 10
	f.relay.cfg.DomainRatePerHour = 10
	f.relay.cfg.DMARCFailRatePerHour = 1
	if _, err := f.relay.Handle(context.Background(), "a@gmail.com", "support@example.com", mailFrom("a@gmail.com", "fa", forged)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(context.Background(), "b@gmail.com", "support@example.com", mailFrom("b@gmail.com", "fb", forged)); !errors.Is(err, ErrBusy) {
		t.Fatalf("second forged message: want ErrBusy, got %v", err)
	}
	if _, err := f.relay.Handle(context.Background(), "c@gmail.com", "support@example.com", mailFrom("c@gmail.com", "gc", gmail)); err != nil {
		t.Fatalf("real gmail mail after forged mail: %v", err)
	}
}

// SPF pass proves the envelope domain only when Cloudflare checked that
// same domain. A pass for another domain proves nothing here.
func TestSPFPassCountsOnlyForTheDomainItChecked(t *testing.T) {
	f := newFixture(t)
	key := func(ar, envFrom string) (string, bool) {
		msg, err := Parse([]byte(crlf(ar + "From: x@" + "sender.example\nSubject: s\n\nhi\n")))
		if err != nil {
			t.Fatal(err)
		}
		k, _, u := f.relay.senderKey(msg, envFrom, "x@sender.example")
		return k, u
	}
	proven := f.relay.store.Index("sender-domain", "bounce.example")
	if k, unproven := key("Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=bounce.example; dmarc=fail header.from=sender.example\n", "b@bounce.example"); unproven || k != proven {
		t.Fatalf("spf pass on the envelope domain: key %q unproven %v", k, unproven)
	}
	if _, unproven := key("Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=other.example; dmarc=fail header.from=sender.example\n", "b@bounce.example"); !unproven {
		t.Fatal("spf pass for another domain was taken as proof")
	}
	if _, unproven := key("Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=bounce.example\nAuthentication-Results: mx.cloudflare.net; dmarc=pass\n", "b@bounce.example"); !unproven {
		t.Fatal("a second Cloudflare header must make the result untrusted")
	}
	// A property inside a comment is the sender's text, not Cloudflare's.
	if _, unproven := key("Authentication-Results: mx.cloudflare.net; spf=pass (domain of smtp.mailfrom=bounce.example@x) smtp.mailfrom=other.example; dmarc=fail\n", "b@bounce.example"); !unproven {
		t.Fatal("a property inside a comment was read")
	}
	if k, unproven := key("Authentication-Results: mx.cloudflare.net; spf=pass (mx.cloudflare.net: domain of b@bounce.example designates 192.0.2.1 as permitted sender) smtp.mailfrom=b@bounce.example; dmarc=none\n", "b@bounce.example"); unproven || k != proven {
		t.Fatalf("Cloudflare's own spf line: key %q unproven %v", k, unproven)
	}
	if _, unproven := key("", "b@bounce.example"); !unproven {
		t.Fatal("mail with no edge result was taken as proven")
	}
}

// RFC 5322 section 3.6 allows one From. Mail with two is refused, so a
// sender can't name a big provider in the From the limit reads and prove
// another domain in the From the edge checked.
func TestMailWithTwoFromHeadersIsRefused(t *testing.T) {
	const ar = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=attacker.example; spf=pass smtp.mailfrom=attacker.example; dmarc=pass header.from=attacker.example\n"
	f := newFixture(t)
	raw := mailFrom("a@gmail.com", "two", ar)
	raw = []byte(strings.Replace(string(raw), "From: ", "From: x@attacker.example\r\nFrom: ", 1))
	_, err := f.relay.Handle(context.Background(), "x@attacker.example", "support@example.com", raw)
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "From") {
		t.Fatalf("two From headers: want Rejected, got %v", err)
	}
}

// DMARC pass proves the From domain only when Cloudflare checked that
// same domain in header.from.
func TestDMARCPassCountsOnlyForTheDomainItChecked(t *testing.T) {
	f := newFixture(t)
	key := func(ar string) (string, bool) {
		msg, err := Parse([]byte(crlf(ar + "From: x@gmail.com\nSubject: s\n\nhi\n")))
		if err != nil {
			t.Fatal(err)
		}
		k, _, u := f.relay.senderKey(msg, "x@attacker.example", "x@gmail.com")
		return k, u
	}
	if _, unproven := key("Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=attacker.example\n"); !unproven {
		t.Fatal("dmarc pass for another domain was taken as proof of the From domain")
	}
	if _, unproven := key("Authentication-Results: mx.cloudflare.net; dmarc=pass\n"); !unproven {
		t.Fatal("dmarc pass with no header.from was taken as proof")
	}
	if k, unproven := key("Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=Gmail.com\n"); unproven || k != f.relay.store.Index("sender-domain", "gmail.com") {
		t.Fatalf("dmarc pass for the From domain: key %q unproven %v", k, unproven)
	}
}
