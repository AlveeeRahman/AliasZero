package relay

import (
	"context"
	"strings"
	"testing"
)

func forwardedFrom(t *testing.T, f *fixture, raw string) string {
	t.Helper()
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(raw)))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	return header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("From")
}

// A display name can claim to be anyone, so the owner sees the real address.
func TestTheForwardShowsTheRealSenderAddress(t *testing.T) {
	f := newFixture(t)
	from := forwardedFrom(t, f, strings.Replace(customerMail, "Jane Doe <jane@customer.example>", "PayPal Security <attacker@evil.example>", 1))
	if !strings.Contains(from, "PayPal Security (attacker@evil.example) via") {
		t.Fatalf("From %q", from)
	}
}

func TestTheForwardShowsADifferentReplyAddress(t *testing.T) {
	f := newFixture(t)
	from := forwardedFrom(t, f, strings.Replace(customerMail, "To: support", "Reply-To: other@else.example\nTo: support", 1))
	if !strings.Contains(from, "replies go to other@else.example") {
		t.Fatalf("From %q", from)
	}
}

func TestCloudflareDMARCFailIsLabelledButStillForwarded(t *testing.T) {
	f := newFixture(t)
	raw := "Authentication-Results: mx.cloudflare.net; dkim=none; spf=fail smtp.mailfrom=bank.example; dmarc=fail (p=none) header.from=bank.example\n" + customerMail
	from := forwardedFrom(t, f, raw)
	if !strings.Contains(from, "Unverified: Jane Doe") {
		t.Fatalf("From %q", from)
	}
}

// Only the topmost header counts, and only when Cloudflare wrote it. Another
// server's Authentication-Results lower down does not add or remove the
// label. A second header in Cloudflare's name is a forgery and counts as a
// fail (TestASecondCloudflareResultHeaderIsAFail).
func TestOnlyCloudflaresTopmostResultCounts(t *testing.T) {
	cases := map[string]string{
		"pass on top":      "Authentication-Results: mx.cloudflare.net; dkim=pass; spf=pass; dmarc=pass header.from=customer.example\nAuthentication-Results: mx.customer.example; dmarc=fail\n",
		"other server":     "Authentication-Results: mx.evil.example; dmarc=fail\n",
		"no dmarc result":  "Authentication-Results: mx.cloudflare.net; dkim=pass\n",
		"no header":        "",
		"pass, mixed case": "Authentication-Results: MX.Cloudflare.NET; DMARC=Pass Header.From=Customer.Example\n",
	}
	for name, top := range cases {
		f := newFixture(t)
		if from := forwardedFrom(t, f, top+customerMail); strings.Contains(from, "Unverified") {
			t.Fatalf("%s: From %q", name, from)
		}
	}
}

// The switch turns the notice off, and mail flows as before.
func TestSenderNoticeCanBeTurnedOff(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.PlainSender = true
	raw := "Authentication-Results: mx.cloudflare.net; dmarc=fail\n" + customerMail
	from := forwardedFrom(t, f, raw)
	if !strings.Contains(from, "Jane Doe via Example Support") || strings.Contains(from, "Unverified") || strings.Contains(from, "jane@") {
		t.Fatalf("From %q", from)
	}
}
