package relay

import (
	"context"
	"net/textproto"
	"testing"
)

func received(lines ...string) *Message {
	h := textproto.MIMEHeader{}
	for _, l := range lines {
		h.Add("Received", l)
	}
	return &Message{Header: h}
}

func TestCloudflareClientReadsOnlyCloudflaresOwnLine(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lines    []string
		ip, helo string
	}{
		{"ipv4", []string{"from mail.customer.example (mail.customer.example [198.51.100.7]) by mx.cloudflare.net (unknown) id abc; Mon, 30 Nov 2026 07:00:00 +0000"}, "198.51.100.7", "mail.customer.example"},
		{"ipv6 literal", []string{"from mx2.customer.example ([IPv6:2001:db8::25]) by alice.mx.cloudflare.net with ESMTPS id x; Mon, 30 Nov 2026 07:00:00 +0000"}, "2001:db8::25", "mx2.customer.example"},
		{"ip only", []string{"from [198.51.100.9] (unknown [198.51.100.9]) by mx.cloudflare.net; Mon, 30 Nov 2026 07:00:00 +0000"}, "198.51.100.9", ""},
		{"only the top line counts", []string{
			"from mail.customer.example (mail.customer.example [198.51.100.7]) by mx.cloudflare.net; Mon, 30 Nov 2026 07:00:00 +0000",
			"from good.example (good.example [203.0.113.5]) by mx.cloudflare.net; Mon, 30 Nov 2026 06:59:00 +0000",
		}, "198.51.100.7", "mail.customer.example"},
		{"top line not Cloudflare's", []string{
			"from evil.example (evil.example [198.51.100.66]) by mail.evil.example; Mon, 30 Nov 2026 07:00:00 +0000",
			"from good.example (good.example [203.0.113.5]) by mx.cloudflare.net; Mon, 30 Nov 2026 06:59:00 +0000",
		}, "", ""},
		{"look-alike host", []string{"from a.example (a.example [198.51.100.7]) by mx.cloudflare.net.evil.example; Mon, 30 Nov 2026 07:00:00 +0000"}, "", ""},
		{"by name only in a comment after the date", []string{"from a.example (a.example [198.51.100.7]) by relay.example; Mon, 30 Nov 2026 by mx.cloudflare.net"}, "", ""},
		{"private address", []string{"from a.example (a.example [10.1.2.3]) by mx.cloudflare.net; Mon, 30 Nov 2026 07:00:00 +0000"}, "", ""},
		{"loopback", []string{"from a.example (localhost [127.0.0.1]) by mx.cloudflare.net; Mon, 30 Nov 2026 07:00:00 +0000"}, "", ""},
		{"no address", []string{"from a.example (a.example) by mx.cloudflare.net; Mon, 30 Nov 2026 07:00:00 +0000"}, "", ""},
		{"none", nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, helo, ok := cloudflareClient(received(tc.lines...))
			if tc.ip == "" {
				if ok {
					t.Fatalf("took %v %q from a line it should not trust", ip, helo)
				}
				return
			}
			if !ok || ip.String() != tc.ip || helo != tc.helo {
				t.Fatalf("got %v %q %v, want %s %q", ip, helo, ok, tc.ip, tc.helo)
			}
		})
	}
}

func TestTheSpamCheckGetsTheSenderIPOnlyWhenOn(t *testing.T) {
	mail := "Received: from mail.customer.example (mail.customer.example [198.51.100.7])\r\n" +
		"\tby mx.cloudflare.net (unknown) id abc; Mon, 30 Nov 2026 07:00:00 +0000\r\n" + crlf(customerMail)
	for _, on := range []bool{false, true} {
		f := newFixture(t)
		sc := &fakeSpam{v: SpamVerdict{Action: SpamNoAction}}
		f.relay.cfg.Spam, f.relay.cfg.SpamSenderIP = sc, on
		if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(mail)); err != nil || res != Forwarded {
			t.Fatalf("got %v %v", res, err)
		}
		if got := sc.env.IP.IsValid(); got != on {
			t.Fatalf("setting %v: IP sent %v (%v)", on, got, sc.env.IP)
		}
		if on && (sc.env.IP.String() != "198.51.100.7" || sc.env.Helo != "mail.customer.example") {
			t.Fatalf("got %+v", sc.env)
		}
	}
}
