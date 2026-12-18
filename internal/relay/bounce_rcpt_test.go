package relay

import (
	"context"
	"strings"
	"testing"
	"time"
)

// With bounce addresses on, each recipient of a reply gets the mail in a
// transaction of its own, with an envelope sender that names that
// recipient (VERP). The customer sees their own bounce address as the
// Return-Path of their copy (RFC 5321 section 4.4). Reports they send to
// it, naming someone on Cc, must not stop that person, however often they
// come (RFC 3464 section 4.1: "a falsified Final-Recipient address").
func TestACustomerCantStopSomeoneOnCcThroughTheirOwnBounceAddress(t *testing.T) {
	f := ccFixture(t, true)
	f.relay.cfg.BounceAddress = true
	ctx := context.Background()
	token := f.forwardRaw(t, dmarcPass+groupMail)
	out := f.ownerTo(t, token)
	if rcpts(out) != "jane@customer.example bob@customer.example carol@partner.example" {
		t.Fatalf("reply to %s", rcpts(out))
	}
	from := map[string]string{}
	for _, s := range out {
		local, _, _ := strings.Cut(s.from, "@")
		if !strings.HasPrefix(local, "reply+b.") || strings.Count(local, ".") != 2 || len(local) > 64 {
			t.Fatalf("envelope sender %q is not a bounce address with a recipient tag", s.from)
		}
		from[s.rcpt] = s.from
	}
	if len(map[string]bool{from["jane@customer.example"]: true, from["bob@customer.example"]: true, from["carol@partner.example"]: true}) != 3 {
		t.Fatalf("recipients share an envelope sender: %v", from)
	}
	origID := header(t, out[0].raw).Header.Get("Message-Id")
	janeAddr, bobAddr := from["jane@customer.example"], from["bob@customer.example"]
	untagged := janeAddr[:strings.LastIndex(janeAddr[:strings.Index(janeAddr, "@")], ".")] + janeAddr[strings.Index(janeAddr, "@"):]
	wrongTag := strings.Replace(janeAddr, "@", "x@", 1)

	reports := func(to, prefix string) {
		t.Helper()
		for i, d := range []time.Duration{0, 25 * time.Hour} {
			f.at(d)
			if _, err := f.relay.Handle(ctx, "", to, dsnWith(prefix+string(rune('a'+i)), "bob@customer.example", "", origID, "failed", "5.1.1")); err != nil {
				t.Fatal(err)
			}
		}
	}

	before := len(f.sender.out)
	reports(janeAddr, "jane")
	if f.stopped(t, "bob@customer.example") {
		t.Fatal("reports sent to the customer's bounce address stopped someone on Cc")
	}
	if len(f.sender.out) == before {
		t.Fatal("the reports were not passed on to the owner")
	}
	if note := noteText(t, f.sender.out[len(f.sender.out)-1].raw); !strings.Contains(note, "did not act on the part about bob@customer.example") {
		t.Fatalf("note does not say the report was not acted on:\n%s", note)
	}
	for _, to := range []string{untagged, wrongTag} {
		reports(to, "x"+to[len(to)-20:len(to)-15])
		if f.stopped(t, "bob@customer.example") {
			t.Fatalf("reports to %q stopped someone on Cc", to)
		}
	}

	reports(bobAddr, "bob")
	if !f.stopped(t, "bob@customer.example") {
		t.Fatal("repeated reports to Bob's own bounce address did not stop Bob")
	}
	if f.stopped(t, "jane@customer.example") || f.stopped(t, "carol@partner.example") {
		t.Fatal("reports about Bob stopped someone else")
	}
}

// The start mail goes to one customer, with that customer's tagged bounce
// address, and the same customer always gets the same one.
func TestAStartMailCarriesTheCustomersOwnBounceAddress(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.BounceAddress = true
	ctx := context.Background()
	token := f.forward(t)
	want, err := f.relay.envelopeFrom(ctx, token, "support@example.com", "jane@customer.example")
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.relay.envelopeFrom(ctx, token, "support@example.com", "JANE@customer.example")
	if err != nil || other != want {
		t.Fatalf("tag depends on letter case: %q %q %v", want, other, err)
	}
	bob, err := f.relay.envelopeFrom(ctx, token, "support@example.com", "bob@customer.example")
	if err != nil || bob == want {
		t.Fatalf("two recipients share a bounce address: %q %v", bob, err)
	}
	if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
		t.Fatal(err)
	}
	if got := f.sender.out[len(f.sender.out)-1].from; got != want {
		t.Fatalf("reply left as %q, want %q", got, want)
	}
}
