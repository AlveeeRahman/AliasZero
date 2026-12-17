package relay

import (
	"context"
	"strings"
	"testing"
)

// With ALIASZERO_ENCRYPTED_REPLIES=pass, a reply the relay can't open must
// reach the customer with its body and its encryption headers unchanged, so
// the customer can decrypt it. This was the only behaviour before 2.0.0.
func TestEncryptedRepliesPassThroughUnchanged(t *testing.T) {
	for _, tc := range []struct{ name, ct, body string }{
		{"pgp-mime", `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="enc"`,
			"--enc\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n--enc\nContent-Type: application/octet-stream\n\n-----BEGIN PGP MESSAGE-----\nwcFMA0owner@gmail.example\n-----END PGP MESSAGE-----\n--enc--\n"},
		{"smime", `application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`,
			"MIAGCSqGSIb3DQEHA6CAMIACAQAxggFowner@gmail.example\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.relay.cfg.EncryptedReplies = "pass"
			token := f.forward(t)
			raw := strings.Replace(ownerReply(token), `multipart/alternative; boundary="b1"`, tc.ct, 1)
			raw = raw[:strings.Index(raw, "\r\n\r\n")+4] + crlf(tc.body)
			if res, err := f.reply(t, token, f.sign(t, raw)); err != nil || res != Replied {
				t.Fatalf("got %v %v", res, err)
			}
			out := f.sender.out[len(f.sender.out)-1].raw
			m := header(t, out)
			if m.Header.Get("Content-Type") != tc.ct {
				t.Fatalf("Content-Type changed to %q", m.Header.Get("Content-Type"))
			}
			if !strings.Contains(string(out), crlf(tc.body)) {
				t.Fatalf("encrypted body changed:\n%s", out)
			}
		})
	}
}

// A customer who encrypts to the support key reaches the owner with the
// encrypted part untouched, so a mail app that holds that key can open it.
func TestEncryptedCustomerMailIsForwardedUnchanged(t *testing.T) {
	f := newFixture(t)
	ct := `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="enc"`
	body := "--enc\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n--enc\nContent-Type: application/octet-stream\n\n-----BEGIN PGP MESSAGE-----\nhQEMA1234\n-----END PGP MESSAGE-----\n--enc--\n"
	in := strings.Replace(crlf(customerMail), "Content-Type: text/plain; charset=utf-8", "Content-Type: "+ct, 1)
	in = in[:strings.Index(in, "\r\n\r\n")+4] + crlf(body)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(in)); err != nil {
		t.Fatal(err)
	}
	out := f.sender.out[len(f.sender.out)-1].raw
	if got := header(t, out).Header.Get("Content-Type"); got != ct {
		t.Fatalf("Content-Type changed to %q", got)
	}
	if !strings.Contains(string(out), crlf(body)) {
		t.Fatalf("encrypted body changed:\n%s", out)
	}
}

// Mail apps with Autocrypt add a header that names the owner's own address
// and key. It must not reach the customer.
func TestAnAutocryptHeaderFromTheOwnerIsDropped(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	raw := strings.Replace(ownerReply(token), "X-Mailer: Personal Mail App\r\n", "Autocrypt: addr=owner@gmail.example; prefer-encrypt=mutual; keydata=mDMEZ\r\n", 1)
	if res, err := f.reply(t, token, f.sign(t, raw)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	out := string(f.sender.out[len(f.sender.out)-1].raw)
	if strings.Contains(strings.ToLower(out), "autocrypt") || strings.Contains(out, "owner@gmail.example") {
		t.Fatalf("owner key header reached the customer:\n%s", out)
	}
}

// A plain reply that quotes an earlier encrypted mail is not encrypted
// itself. With the default refuse setting and no relay key it must still
// go out, as it did in 1.7.
func TestAPlainReplyQuotingAPGPBlockGoesOut(t *testing.T) {
	f := newFixture(t)
	if f.relay.cfg.EncryptedReplies == "pass" {
		t.Fatal("the fixture must refuse encrypted replies, as the default does")
	}
	token := f.forward(t)
	quote := "> -----BEGIN PGP MESSAGE-----\r\n> hQEMA1234\r\n> -----END PGP MESSAGE-----\r\n"
	raw := strings.Replace(ownerReply(token), "> Hello, does it work on ESP32?\r\n", "> Hello, does it work on ESP32?\r\n"+quote, 1)
	if !strings.Contains(raw, quote) {
		t.Fatal("test reply was not built")
	}
	if res, err := f.reply(t, token, f.sign(t, raw)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	out := string(f.sender.out[len(f.sender.out)-1].raw)
	if !strings.Contains(out, "Yes, it runs on ESP32-S3.") {
		t.Fatalf("reply body missing:\n%s", out)
	}
}
