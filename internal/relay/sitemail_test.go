package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

// siteSigner gives the fixture a DKIM key for the support domain itself, as
// a website or shop that is allowed to send for example.com would have. The
// owner's own provider key keeps working.
type siteSigner struct {
	key      *rsa.PrivateKey
	domain   string
	selector string
}

func newSiteSigner(t *testing.T, f *fixture, domain, selector string) *siteSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	record := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
	prev := f.relay.cfg.LookupTXT
	f.relay.cfg.LookupTXT = func(name string) ([]string, error) {
		if name == selector+"._domainkey."+domain {
			return []string{record}, nil
		}
		return prev(name)
	}
	return &siteSigner{key: key, domain: domain, selector: selector}
}

func (s *siteSigner) sign(t *testing.T, raw string) []byte {
	t.Helper()
	return s.signAs(t, raw, s.key)
}

// signAs signs with d= and s= of this signer but with any key, so a test can
// forge a signature for the domain with a key that is not published.
func (s *siteSigner) signAs(t *testing.T, raw string, key *rsa.PrivateKey) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := dkim.Sign(&b, strings.NewReader(raw), &dkim.SignOptions{
		Domain: s.domain, Selector: s.selector, Signer: key,
		HeaderKeys: []string{"From", "Reply-To", "To", "Subject", "Date", "Message-ID"},
	}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// cloudflare puts a Cloudflare Email Routing Authentication-Results header on
// top, as Cloudflare does on arrival.
func cloudflare(dmarc string, raw []byte) []byte {
	h := "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=example.com; spf=pass smtp.mailfrom=example.com; dmarc=" + dmarc + " header.from=example.com\r\n"
	return append([]byte(h), raw...)
}

// siteForm is a WordPress contact form mail: From the site, the visitor in
// Reply-To.
func siteForm(from string) string {
	return crlf(`From: ` + from + `
Reply-To: Jane Doe <jane@customer.example>
To: support@example.com
Subject: New message from the contact form
Date: Mon, 30 Nov 2026 07:00:00 +0000
Message-ID: <wp1@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello, does it work on ESP32?
`)
}

func (f *fixture) toSupport(t *testing.T, raw []byte) (Result, error) {
	t.Helper()
	return f.relay.Handle(context.Background(), envFrom, "support@example.com", raw)
}

// checkSiteForward checks that exactly one mail went out, to the owner, as a
// forward whose customer is the visitor and whose reply path is a reply
// address. Nothing may reach the visitor.
func checkSiteForward(t *testing.T, f *fixture) {
	t.Helper()
	if len(f.sender.out) != 1 {
		t.Fatalf("sent %d mails, want 1", len(f.sender.out))
	}
	s := f.sender.out[0]
	if s.rcpt != "owner@gmail.example" {
		t.Fatalf("sent to %q, want only the owner", s.rcpt)
	}
	out := header(t, s.raw)
	if got := out.Header.Get("X-AliasZero-From"); got != "jane@customer.example" {
		t.Fatalf("forward names %q as the customer, want the Reply-To visitor", got)
	}
	if !replyAddr.MatchString(out.Header.Get("Reply-To")) || !replyAddr.MatchString(out.Header.Get("From")) {
		t.Fatalf("forward From %q / Reply-To %q are not reply addresses", out.Header.Get("From"), out.Header.Get("Reply-To"))
	}
}

// A site form mail signed for our domain reaches the owner.
func TestSignedSiteFormMailIsForwarded(t *testing.T) {
	f := newFixture(t)
	site := newSiteSigner(t, f, "example.com", "site")
	res, err := f.toSupport(t, site.sign(t, siteForm("WordPress <wordpress@example.com>")))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	checkSiteForward(t, f)
}

// A subdomain signature is aligned too, as DMARC relaxed alignment allows.
func TestSiteFormMailSignedBySubdomainIsForwarded(t *testing.T) {
	f := newFixture(t)
	site := newSiteSigner(t, f, "mail.example.com", "site")
	res, err := f.toSupport(t, site.sign(t, siteForm("WordPress <wordpress@example.com>")))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	checkSiteForward(t, f)
}

// Cloudflare's own DMARC pass is enough, with no DKIM key the relay can see.
func TestSiteFormMailWithCloudflareDMARCPassIsForwarded(t *testing.T) {
	f := newFixture(t)
	res, err := f.toSupport(t, cloudflare("pass", []byte(siteForm("WordPress <wordpress@example.com>"))))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	checkSiteForward(t, f)
}

// A shop such as Shopify can send its contact form from the support address
// itself. Signed for our domain, it reaches the owner.
func TestShopFormMailFromTheSupportAddressIsForwarded(t *testing.T) {
	f := newFixture(t)
	site := newSiteSigner(t, f, "example.com", "shop")
	res, err := f.toSupport(t, site.sign(t, siteForm("Example Shop <support@example.com>")))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	checkSiteForward(t, f)
}

// Anyone can write From our domain. Without proof the mail was sent for our
// domain it is dropped, whatever it claims, and nothing goes out.
func TestSpoofedSiteFormMailIsDropped(t *testing.T) {
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(f *fixture, s *siteSigner) []byte{
		"unsigned": func(f *fixture, s *siteSigner) []byte {
			return []byte(siteForm("WordPress <wordpress@example.com>"))
		},
		"unsigned from the support address": func(f *fixture, s *siteSigner) []byte {
			return []byte(siteForm("Example Shop <support@example.com>"))
		},
		"signed for example.com with a key that is not published": func(f *fixture, s *siteSigner) []byte {
			return s.signAs(t, siteForm("WordPress <wordpress@example.com>"), wrongKey)
		},
		"validly signed by another domain": func(f *fixture, s *siteSigner) []byte {
			// The owner's provider key signs d=gmail.example: valid, not aligned.
			return f.sign(t, siteForm("WordPress <wordpress@example.com>"))
		},
		"signed by a look-alike domain": func(f *fixture, s *siteSigner) []byte {
			evil := newSiteSigner(t, f, "example.com.evil.example", "site")
			return evil.sign(t, siteForm("WordPress <wordpress@example.com>"))
		},
		"Cloudflare says DMARC fail": func(f *fixture, s *siteSigner) []byte {
			return cloudflare("fail", []byte(siteForm("WordPress <wordpress@example.com>")))
		},
		"Cloudflare says DMARC fail on a validly signed mail": func(f *fixture, s *siteSigner) []byte {
			return cloudflare("fail", s.sign(t, siteForm("WordPress <wordpress@example.com>")))
		},
		"forged DMARC pass below Cloudflare's fail": func(f *fixture, s *siteSigner) []byte {
			forged := []byte("Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=example.com\r\n" + siteForm("WordPress <wordpress@example.com>"))
			return cloudflare("fail", forged)
		},
		"DMARC pass from a server that is not Cloudflare": func(f *fixture, s *siteSigner) []byte {
			return []byte("Authentication-Results: mx.evil.example; dmarc=pass header.from=example.com\r\n" + siteForm("WordPress <wordpress@example.com>"))
		},
		"Reply-To changed after signing": func(f *fixture, s *siteSigner) []byte {
			signed := s.sign(t, siteForm("WordPress <wordpress@example.com>"))
			return bytes.Replace(signed, []byte("jane@customer.example"), []byte("mallory@evil.example"), 1)
		},
		"second From added on top of a signed mail": func(f *fixture, s *siteSigner) []byte {
			signed := s.sign(t, siteForm("WordPress <wordpress@example.com>"))
			return append([]byte("From: Example Shop <support@example.com>\r\n"), signed...)
		},
		"second Reply-To added on top of a signed mail": func(f *fixture, s *siteSigner) []byte {
			signed := s.sign(t, siteForm("WordPress <wordpress@example.com>"))
			return append([]byte("Reply-To: <mallory@evil.example>\r\n"), signed...)
		},
	}
	for name, build := range cases {
		f := newFixture(t)
		s := newSiteSigner(t, f, "example.com", "site")
		res, err := f.toSupport(t, build(f, s))
		if err != nil || res != Dropped || len(f.sender.out) != 0 {
			t.Errorf("%s: got %v %v, sent %d", name, res, err, len(f.sender.out))
		}
	}
}

// Even signed for our domain, mail that looks like the relay's own or names
// no visitor is still a loop.
func TestSignedOwnDomainMailWithoutAVisitorIsStillALoop(t *testing.T) {
	cases := map[string]string{
		"no Reply-To":          "From: WordPress <wordpress@example.com>",
		"Reply-To our domain":  "From: WordPress <wordpress@example.com>\nReply-To: <info@example.com>",
		"from a reply address": "From: <reply+abcdefghijklmnopqrst@example.com>\nReply-To: <jane@customer.example>",
		"a forward came back":  "From: WordPress <wordpress@example.com>\nReply-To: <jane@customer.example>\nX-AliasZero-To: support@example.com",
		"from a start address": "From: <reply+start.abc@example.com>\nReply-To: <jane@customer.example>",
	}
	for name, head := range cases {
		f := newFixture(t)
		site := newSiteSigner(t, f, "example.com", "site")
		m := strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>", head, 1)
		res, err := f.toSupport(t, site.sign(t, crlf(m)))
		if err != nil || res != Dropped || len(f.sender.out) != 0 {
			t.Errorf("%s: got %v %v, sent %d", name, res, err, len(f.sender.out))
		}
	}
}

// An owner mailbox on the support domain is never taken for a site mailer.
func TestOwnerMailboxOnOurDomainIsNotASiteMailer(t *testing.T) {
	f := newFixtureAt(t, "owner@example.com", "example.com", "s1")
	res, err := f.toSupport(t, f.sign(t, siteForm("Owner <owner@example.com>")))
	if err != nil || res != Dropped || len(f.sender.out) != 0 {
		t.Fatalf("got %v %v, sent %d", res, err, len(f.sender.out))
	}
}

// The relay's own answer to a customer goes out From the support address.
// If a copy comes back to the support address, even with Cloudflare's DMARC
// pass on top, it is dropped and nothing more is sent.
func TestTheRelaysOwnAnswerComingBackIsDropped(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	if res, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil || res != Replied {
		t.Fatalf("owner reply: %v %v", res, err)
	}
	answer := f.sender.out[len(f.sender.out)-1]
	if !strings.Contains(header(t, answer.raw).Header.Get("From"), "support@example.com") {
		t.Fatalf("answer not From the support address")
	}
	before := len(f.sender.out)
	res, err := f.toSupport(t, cloudflare("pass", answer.raw))
	if err != nil || res != Dropped || len(f.sender.out) != before {
		t.Fatalf("returned answer: got %v %v, sent %d more", res, err, len(f.sender.out)-before)
	}
	// The same answer with a visitor added to Reply-To is still known by
	// its Message-ID.
	withVisitor := append([]byte("Reply-To: <jane@customer.example>\r\n"), answer.raw...)
	res, err = f.toSupport(t, cloudflare("pass", withVisitor))
	if err != nil || res != Dropped || len(f.sender.out) != before {
		t.Fatalf("returned answer with Reply-To: got %v %v, sent %d more", res, err, len(f.sender.out)-before)
	}
}

// Spoofed mail From our domain sent to a conversation's reply address can't
// make the relay write to the customer: only the owner may answer.
func TestSpoofedOwnDomainMailToAReplyAddressIsNotRelayed(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	before := len(f.sender.out)
	for _, from := range []string{"WordPress <wordpress@example.com>", "Example Shop <support@example.com>"} {
		m := strings.Replace(ownerReply(token), "From: Owner Name <owner@gmail.example>", "From: "+from, 1)
		res, err := f.reply(t, token, cloudflare("pass", []byte(m)))
		if res == Replied || len(f.sender.out) != before {
			t.Fatalf("%s: got %v %v, sent %d more", from, res, err, len(f.sender.out)-before)
		}
	}
}
