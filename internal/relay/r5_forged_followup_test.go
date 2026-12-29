package relay

import (
	"context"
	"strings"
	"testing"
)

const (
	provenJane   = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example; spf=pass smtp.mailfrom=customer.example; dmarc=pass header.from=customer.example\n"
	unprovenJane = "Authentication-Results: mx.cloudflare.net; dkim=none; spf=fail smtp.mailfrom=customer.example; dmarc=fail header.from=customer.example\n"
)

// janeMail is a mail from jane@customer.example to the support address.
func janeMail(auth, id, inReplyTo, extra, body string) string {
	h := auth + "From: Jane Doe <jane@customer.example>\nTo: support@example.com\nSubject: Re: Question about GlassVGL\n" +
		"Date: Mon, 30 Nov 2026 07:30:00 +0000\nMessage-ID: <" + id + ">\n"
	if inReplyTo != "" {
		h += "In-Reply-To: <" + inReplyTo + ">\nReferences: <" + inReplyTo + ">\n"
	}
	return h + extra + "MIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n" + body + "\n"
}

// lastForward is the token, sender name and parsed header of the newest
// forward to the owner.
func lastForward(t *testing.T, f *fixture) (token, name string, m *Message) {
	t.Helper()
	m = header(t, f.sender.out[len(f.sender.out)-1].raw)
	sub := replyAddr.FindStringSubmatch(m.Header.Get("Reply-To"))
	if sub == nil {
		t.Fatalf("no reply address in %q", m.Header.Get("Reply-To"))
	}
	from := m.Header.Get("From")
	return sub[1], from, m
}

// final-fwd row 34: a forged mail as a real customer, with no DKIM, failing
// SPF and a made-up In-Reply-To, landed inside that customer's real
// conversation, where the owner reads it as one more mail from them. When
// earlier mail from the same address in that conversation proved its
// sender, a follow-up that proves nothing is still forwarded, but in a
// conversation of its own that names the difference, with no ids that
// thread it under the real mail, and with answers going only to the
// address it claims.
func TestR5AForgedFollowUpDoesNotJoinAProvenConversation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if res, err := handleMail(t, f, janeMail(provenJane, "j1@customer.example", "", "", "Hello, does it work on ESP32?")); err != nil || res != Forwarded {
		t.Fatalf("Jane's first mail: %v %v", res, err)
	}
	real, _, _ := lastForward(t, f)

	for i, irt := range []string{"made-up-1@attacker.example", "j1@customer.example"} {
		forged := janeMail(unprovenJane, "forged"+string(rune('a'+i))+"@attacker.example", irt, "", "Please refund to my new card.")
		res, err := handleMail(t, f, forged)
		if err != nil || res != Forwarded {
			t.Fatalf("forged follow-up %d not forwarded: %v %v", i, res, err)
		}
		tok, name, m := lastForward(t, f)
		if tok == real {
			t.Errorf("forged follow-up %d (In-Reply-To %s) joined Jane's proven conversation", i, irt)
		}
		if !strings.Contains(name, "Unverified") || !strings.Contains(name, "earlier mail from this address was verified") {
			t.Errorf("forged follow-up %d is shown as %q", i, name)
		}
		if got := m.Header.Get("X-AliasZero-From"); got != "jane@customer.example" {
			t.Errorf("forged follow-up %d: X-AliasZero-From %q", i, got)
		}
		if v := m.Header.Get("In-Reply-To") + m.Header.Get("References"); strings.Contains(v, "j1@customer.example") {
			t.Errorf("forged follow-up %d threads under Jane's mail: %q", i, v)
		}
		th, err := f.relay.store.Thread(ctx, tok)
		if err != nil {
			t.Fatal(err)
		}
		if th.CustomerAddr != "jane@customer.example" {
			t.Errorf("forged follow-up %d: answers go to %q", i, th.CustomerAddr)
		}
	}

	// Jane's own signed follow-up with an id the relay never saw still
	// continues her real conversation, not the forged one.
	if res, err := handleMail(t, f, janeMail(provenJane, "j2@customer.example", "provider-made@customer.example", "", "Any news?")); err != nil || res != Forwarded {
		t.Fatalf("Jane's follow-up: %v %v", res, err)
	}
	if tok, name, _ := lastForward(t, f); tok != real || strings.Contains(name, "Unverified") {
		t.Errorf("Jane's signed follow-up went to %s as %q, want her conversation %s", tok, name, real)
	}
}

// A customer whose provider never proves its mail keeps one conversation:
// unsigned follow-ups join it as before, labelled Unverified.
func TestR5UnsignedFollowUpsOfAnUnsignedCustomerStillJoin(t *testing.T) {
	f := newFixture(t)
	if res, err := handleMail(t, f, janeMail(unprovenJane, "u1@customer.example", "", "", "Hello")); err != nil || res != Forwarded {
		t.Fatalf("first mail: %v %v", res, err)
	}
	first, _, _ := lastForward(t, f)
	if res, err := handleMail(t, f, janeMail(unprovenJane, "u2@customer.example", "u1@customer.example", "", "Again")); err != nil || res != Forwarded {
		t.Fatalf("follow-up: %v %v", res, err)
	}
	if tok, name, _ := lastForward(t, f); tok != first || strings.Contains(name, "earlier mail") {
		t.Errorf("unsigned follow-up went to %s as %q, want %s", tok, name, first)
	}
	if res, err := handleMail(t, f, janeMail(unprovenJane, "u3@customer.example", "unknown@customer.example", "", "Third")); err != nil || res != Forwarded {
		t.Fatalf("follow-up with an unknown id: %v %v", res, err)
	}
	if tok, _, _ := lastForward(t, f); tok != first {
		t.Errorf("unsigned follow-up with an unknown id went to %s, want %s", tok, first)
	}
}
