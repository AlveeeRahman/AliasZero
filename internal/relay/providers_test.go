package relay

import (
	"context"
	"encoding/base64"
	"errors"
	"net/textproto"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

// The header lists below are the ones the providers put in h= (see
// owner_signature_test.go). Outlook.com's comes from a real outlook.com
// signature (d=outlook.com, s=selector1) and MSN's is the same. The tests
// sign without t=, as these providers do.

// provider is one mail service an owner may reply from.
type provider struct {
	name, owner, domain, selector string
	keys                          []string
	cname                         string // the selector record's CNAME target, if any
}

var providers = []provider{
	{"Gmail", "owner@gmail.example", "gmail.example", "20230601", gmailKeys, ""},
	{"Proton", "owner@proton.example", "proton.example", "protonmail", protonKeys, ""},
	{"Apple Mail on iCloud", "owner@icloud.example", "icloud.example", "1a1hai", icloudKeys, ""},
	{"Outlook.com", "owner@outlook.com", "outlook.com", "selector1", outlookKeys, ""},
	{"Hotmail UK", "owner@hotmail.co.uk", "hotmail.co.uk", "selector1", outlookKeys, ""},
	{"MSN", "owner@msn.com", "msn.com", "selector1", outlookKeys, ""},
	{"Microsoft 365 initial domain", "owner@contoso.onmicrosoft.com", "contoso.onmicrosoft.com", "selector1-contoso-onmicrosoft-com", outlookKeys, ""},
	{"Microsoft 365 custom domain, old CNAME", "owner@contoso.example", "contoso.example", "selector1", outlookKeys,
		"selector1-contoso-example._domainkey.contoso.onmicrosoft.com."},
	{"Microsoft 365 custom domain, new CNAME", "owner@fabrikam.example", "fabrikam.example", "selector2", outlookKeys,
		"selector2-fabrikam-example._domainkey.fabrikam.n-v1.dkim.mail.microsoft."},
}

func (p provider) fixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixtureAt(t, p.owner, p.domain, p.selector)
	if p.cname != "" {
		f.cnames[p.selector+"._domainkey."+p.domain] = p.cname
	}
	return f
}

// unsignedTo reports whether the provider leaves To out of its signature.
func (p provider) unsignedTo() bool { return signCount(p.keys, "to") == 0 }

func (p provider) mail(raw string) string {
	return strings.ReplaceAll(raw, "owner@gmail.example", p.owner)
}

// lastSent is the last mail sent, with its envelope recipient.
func lastSent(t *testing.T, f *fixture) (string, string) {
	t.Helper()
	o := f.sender.out[len(f.sender.out)-1]
	return o.rcpt, string(o.raw)
}

// A plain reply and a first mail to a start address go out from every one
// of the four mail services, and the owner's address never reaches the
// customer. A start mail from Outlook or Microsoft 365 goes out once the
// owner confirms it.
func TestRepliesFromOutlookProtonGmailAndAppleMailAllGoOut(t *testing.T) {
	for _, p := range providers {
		t.Run(p.name, func(t *testing.T) {
			f := p.fixture(t)
			token := f.forward(t)
			if res, err := f.reply(t, token, signNoTime(t, f, p.mail(ownerReply(token)), p.keys)); err != nil || res != Replied {
				t.Fatalf("reply: got %v %v", res, err)
			}
			to, raw := lastSent(t, f)
			if to != "jane@customer.example" || strings.Contains(raw, p.owner) {
				t.Fatalf("reply went to %q or named the owner:\n%s", to, raw)
			}
			start := StartAddress("reply+", "example.com", "dan@dan.example")
			if res, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil || res != Replied {
				t.Fatalf("start address: got %v %v", res, err)
			}
			// Outlook and Microsoft 365 don't sign To, so their start mail
			// waits for the owner to answer a note, then goes out.
			if p.unsignedTo() {
				to, note := lastSent(t, f)
				if to != p.owner {
					t.Fatalf("note went to %q", to)
				}
				ok := confirmAddrIn(t, note)
				if res, err := f.relay.Handle(context.Background(), envFrom, ok, signNoTime(t, f, p.mail(confirmMail(ok, "<confirm1@mail.example>")), p.keys)); err != nil || res != Replied {
					t.Fatalf("confirm: got %v %v", res, err)
				}
			}
			if to, raw := lastSent(t, f); to != "dan@dan.example" || strings.Contains(raw, p.owner) {
				t.Fatalf("start mail went to %q or named the owner:\n%s", to, raw)
			}
		})
	}
}

// Apple Mail on iCloud signs To but not Cc. A reply with a colleague in Cc
// goes out, and a start address only in an added Cc does not.
func TestAppleMailOnICloudWithACc(t *testing.T) {
	p := providers[2]
	f := p.fixture(t)
	token := f.forward(t)
	raw := strings.Replace(p.mail(ownerReply(token)), "Subject:", "Cc: Colleague <colleague@other.example>\r\nSubject:", 1)
	if res, err := f.reply(t, token, signNoTime(t, f, raw, p.keys)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	victim := StartAddress("reply+", "example.com", "victim@victim.example")
	forged := append([]byte("Cc: <"+victim+">\r\n"), signNoTime(t, f, p.mail(ownerMailToSomeoneElse()), p.keys)...)
	var rej Rejected
	if _, err := f.relay.Handle(context.Background(), envFrom, victim, forged); !errors.As(err, &rej) || !strings.Contains(rej.Reason, "Cc header") {
		t.Fatalf("added Cc: want a refusal, got %v", err)
	}
}

// protonSignedReply is a PGP/MIME signed reply (RFC 3156) with the sender's
// public key attached, the shape Proton Mail sends when "Sign external
// messages" and "Attach public key" are on.
func protonSignedReply(token, owner string) string {
	key := "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n\r\n" +
		base64.StdEncoding.EncodeToString([]byte("\x98\x33\x04key\xb4\x1eOwner Name <"+owner+">")) +
		"\r\n-----END PGP PUBLIC KEY BLOCK-----\r\n"
	file := "publickey - " + owner + " - 0x1234ABCD.asc"
	return crlf(`From: Owner Name <`+owner+`>
To: Jane Doe <reply+`+token+`@example.com>
Subject: Re: Question about GlassVGL
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <proton1@proton.example>
In-Reply-To: <c1@customer.example>
References: <c1@customer.example>
MIME-Version: 1.0
Content-Type: multipart/signed; protocol="application/pgp-signature"; micalg=pgp-sha512; boundary="------sig"

This is an OpenPGP/MIME signed message (RFC 4880 and 3156)
--------sig
Content-Type: multipart/mixed; boundary="------mix"

--------mix
Content-Type: text/plain; charset=utf-8

Yes, it runs on ESP32-S3.

On Monday, Jane via Support <reply+`+token+`@example.com> wrote:
> Does it run?
--------mix
Content-Type: application/pgp-keys; name="`+file+`"
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="`+file+`"

`) + base64.StdEncoding.EncodeToString([]byte(key)) + crlf(`
--------mix--

--------sig
Content-Type: application/pgp-signature; name="OpenPGP_signature.asc"
Content-Disposition: attachment; filename="OpenPGP_signature.asc"

-----BEGIN PGP SIGNATURE-----

wnUEARYKACcFgmdTcGkJkAAAAAAAAAAAFiEEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-----END PGP SIGNATURE-----

--------sig--
`)
}

// A signed Proton reply with the public key attached goes out unsigned and
// without the key: the text reaches the customer, nothing that names the
// owner does.
func TestASignedProtonReplyWithItsPublicKeyGoesOut(t *testing.T) {
	p := providers[1]
	f := p.fixture(t)
	token := f.forward(t)
	if res, err := f.reply(t, token, signNoTime(t, f, protonSignedReply(token, p.owner), p.keys)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	_, raw := lastSent(t, f)
	msg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	flat := string(flatten(msg.Header, msg.Body, 0))
	for _, bad := range []string{p.owner, "PGP SIGNATURE", "PUBLIC KEY", "publickey", "multipart/signed", "pgp-keys"} {
		if strings.Contains(raw, bad) || strings.Contains(flat, bad) {
			t.Errorf("%q reached the customer:\n%s", bad, raw)
		}
	}
	if !strings.Contains(flat, "Yes, it runs on ESP32-S3.") {
		t.Fatalf("the text was lost:\n%s", raw)
	}
}

// The same reply signed inline (PGP/Inline) goes out as plain text.
func TestAnInlineSignedProtonReplyGoesOut(t *testing.T) {
	p := providers[1]
	f := p.fixture(t)
	token := f.forward(t)
	raw := crlf(`From: Owner Name <` + p.owner + `>
To: Jane Doe <reply+` + token + `@example.com>
Subject: Re: Question about GlassVGL
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <proton2@proton.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Yes, it runs on ESP32-S3.
-----BEGIN PGP SIGNATURE-----

wnUEARYKACcFgmdTcGkJkAAAAAAAAAAAFiEEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-----END PGP SIGNATURE-----
`)
	if res, err := f.reply(t, token, signNoTime(t, f, raw, p.keys)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	_, out := lastSent(t, f)
	if strings.Contains(out, "PGP") || !strings.Contains(out, "Yes, it runs on ESP32-S3.") {
		t.Fatalf("got:\n%s", out)
	}
}

// The Outlook exception is on by default and only for Microsoft. With
// ALIASZERO_ALLOW_OUTLOOK=0, and for anyone else who doesn't sign To, the
// reply is refused. Even for Outlook the mail must name the address it
// arrived at.
func TestTheOutlookExceptionIsOnlyForMicrosoft(t *testing.T) {
	var rej Rejected
	out := providers[3]
	f := out.fixture(t)
	f.relay.cfg.RefuseOutlook = true
	token := f.forward(t)
	if _, err := f.reply(t, token, signNoTime(t, f, out.mail(ownerReply(token)), out.keys)); !errors.As(err, &rej) {
		t.Fatalf("setting off: want a refusal, got %v", err)
	}

	g := out.fixture(t)
	victim := StartAddress("reply+", "example.com", "victim@victim.example")
	if _, err := g.relay.Handle(context.Background(), envFrom, victim, signNoTime(t, g, out.mail(ownerMailToSomeoneElse()), out.keys)); !errors.As(err, &rej) {
		t.Fatalf("Outlook mail to someone else: want a refusal, got %v", err)
	}

	for target, want := range map[string]bool{
		"selector1-x-example._domainkey.x.onmicrosoft.com.":              true,
		"selector1-x-example._domainkey.x.r-v1.dkim.mail.microsoft":      true,
		"selector1-x-example._domainkey.x.onmicrosoft.com.evil.example.": false,
		"dkim.mail.microsoft.evil.example":                               false,
		"fm1.x.example.dkim.fmhosted.example.":                           false,
		"selector1._domainkey.x.example.":                                false,
	} {
		h := provider{"custom", "owner@x.example", "x.example", "selector1", outlookKeys, target}
		f := h.fixture(t)
		token := f.forward(t)
		_, err := f.reply(t, token, signNoTime(t, f, h.mail(ownerReply(token)), h.keys))
		if got := err == nil; got != want {
			t.Errorf("CNAME %s: accepted %v, want %v (%v)", target, got, want, err)
		}
	}
}

// Look-alike signing domains are not Microsoft.
func TestLookAlikeDomainsAreNotMicrosoft(t *testing.T) {
	msg := &Message{Header: textproto.MIMEHeader{}}
	for d, want := range map[string]bool{
		"outlook.com": true, "hotmail.com": true, "live.com": true, "msn.com": true,
		"hotmail.co.uk": true, "outlook.de": true, "live.com.au": true, "a.onmicrosoft.com": true,
		"outlook.com.evil.example": false, "outlookx.com": false, "myoutlook.com": false,
		"outlook.evil": false, "evil-onmicrosoft.com": false, "onmicrosoft.com.evil.example": false,
		"gmail.com": false, "outlook.co.evil": false,
	} {
		if got := microsoftSigned(msg, &dkim.Verification{Domain: d}, func(string) (string, error) { return "", errors.New("nx") }); got != want {
			t.Errorf("%s: got %v, want %v", d, got, want)
		}
	}
}
