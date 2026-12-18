package relay

import (
	"context"
	"strings"
	"testing"
)

// The customer answers the owner's reply with In-Reply-To and References
// that name the id the relay gave that reply. The owner's mailbox only ever
// held the id its own mail had, so the forward names that one instead and
// the owner's mail program threads the answer under the owner's own reply
// (RFC 5322 section 3.6.4).
func TestCustomerAnswerPointsAtTheOwnersOwnMessage(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	out := f.ownerTo(t, token) // the owner's mail has Message-ID <CAowner2@mail.gmail.example>
	outward := header(t, out[0].raw).Header.Get("Message-Id")
	if outward == "" || strings.Contains(outward, "CAowner") {
		t.Fatalf("reply went out with Message-ID %q", outward)
	}
	answer := strings.NewReplacer(
		"Message-ID: <c1@customer.example>", "Message-ID: <c2@customer.example>\nIn-Reply-To: "+outward+"\nReferences: <c1@customer.example> "+outward,
		"Subject: Question about GlassVGL", "Subject: Re: Question about GlassVGL",
	).Replace(customerMail)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(answer))); err != nil {
		t.Fatal(err)
	}
	fwd := header(t, f.sender.out[len(f.sender.out)-1].raw)
	if got := fwd.Header.Get("In-Reply-To"); got != "<CAowner2@mail.gmail.example>" {
		t.Fatalf("In-Reply-To %q", got)
	}
	refs := MessageIDs(fwd.Header.Get("References"))
	if strings.Contains(strings.Join(refs, " "), outward) || !strings.Contains(strings.Join(refs, " "), "<CAowner2@mail.gmail.example>") {
		t.Fatalf("References %q", fwd.Header.Get("References"))
	}
	if refs[len(refs)-1] != "<c2@customer.example>" {
		t.Fatalf("References %q", fwd.Header.Get("References"))
	}
}

// Someone else who names the id of the owner's reply to Jane starts a
// conversation of their own, and the forward keeps the id as they wrote it:
// the id the owner's mail had in Jane's conversation never leaves it.
func TestStrangerNamingAnotherConversationsIDLearnsNothing(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	out := f.ownerTo(t, token)
	outward := header(t, out[0].raw).Header.Get("Message-Id")
	other := strings.NewReplacer(
		"From: Jane Doe <jane@customer.example>", "From: Sam Roe <sam@other.example>",
		"Message-ID: <c1@customer.example>", "Message-ID: <s1@other.example>\nIn-Reply-To: "+outward+"\nReferences: "+outward,
	).Replace(customerMail)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(other))); err != nil {
		t.Fatal(err)
	}
	fwd := f.sender.out[len(f.sender.out)-1].raw
	if strings.Contains(string(fwd), "CAowner2") {
		t.Fatalf("the owner's id from Jane's conversation reached Sam's forward:\n%s", fwd)
	}
	if got := header(t, fwd).Header.Get("In-Reply-To"); got != outward {
		t.Fatalf("In-Reply-To %q, want %q", got, outward)
	}
}
