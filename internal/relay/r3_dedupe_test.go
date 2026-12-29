package relay

import (
	"context"
	"strings"
	"testing"
)

// r2-mail N2: someone who saw a customer's mail sends a copy first, with the
// same envelope sender, From, body and Message-ID but a Reply-To and Subject
// of their own and no DKIM signature. The real, signed mail that comes after
// must still reach the owner, not be dropped as a duplicate.
func TestR3AnEarlierForgedCopyDoesNotSwallowTheSignedMail(t *testing.T) {
	signed := "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example; spf=pass smtp.mailfrom=customer.example; dmarc=pass header.from=customer.example\n"
	unsigned := "Authentication-Results: mx.cloudflare.net; dkim=none; spf=pass smtp.mailfrom=customer.example; dmarc=pass header.from=customer.example\n"
	forged := strings.NewReplacer("Subject: Question about GlassVGL", "Subject: Refund details\nReply-To: jane.refunds@attacker.example").Replace(customerMail)
	for name, first := range map[string]string{
		"own Reply-To and Subject":      unsigned + forged,
		"same headers, only not signed": unsigned + customerMail,
		"own Reply-To, signed the same": signed + forged,
		"own Cc":                        strings.Replace(signed+customerMail, "To: support@example.com", "To: support@example.com\nCc: eve@attacker.example", 1),
	} {
		f := newFixture(t)
		ctx := context.Background()
		if _, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(first))); err != nil {
			t.Fatalf("%s: first copy: %v", name, err)
		}
		res, err := f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(signed+customerMail)))
		if err != nil || res == Dropped || len(f.sender.out) != 2 {
			t.Errorf("%s: the real mail was dropped as a duplicate: %v %v, %d forwards", name, res, err, len(f.sender.out))
		}
		// A retry of the real mail is still a duplicate.
		res, _ = f.relay.Handle(ctx, envFrom, "support@example.com", []byte(crlf(signed+customerMail)))
		if res != Dropped {
			t.Errorf("%s: a retry of the real mail was forwarded again: %v", name, res)
		}
	}
}
