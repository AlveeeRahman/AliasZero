package relay

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Mail a customer encrypted or signed with their own app's tools reaches the
// owner unchanged: Outlook's S/MIME and Purview Message Encryption, Proton's
// password-protected mail and plain S/MIME signing. AliasZero never opens,
// strips or rewraps it, so the owner's app can open or check it as sent.
func TestCustomerEncryptionFromOtherProvidersIsForwardedUnchanged(t *testing.T) {
	for _, tc := range []struct{ name, ct, body string }{
		{"S/MIME encrypted (Outlook, Apple Mail)", `application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`,
			"MIAGCSqGSIb3DQEHA6CAMIACAQAxggFhMIIBXQIBADBFMDExCzAJBgNVBAYTAlVT\n"},
		{"S/MIME signed, opaque", `application/pkcs7-mime; smime-type=signed-data; name="smime.p7m"`,
			"MIAGCSqGSIb3DQEHAqCAMIACAQExDzANBglghkgBZQMEAgEFADCABgkqhkiG9w0B\n"},
		{"S/MIME signed, detached", `multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="sig"`,
			"--sig\nContent-Type: text/plain; charset=utf-8\n\nSigned question from Jane.\n--sig\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\nContent-Transfer-Encoding: base64\n\nMIAGCSqGSIb3DQEHAqCAMIACAQExDzANBglghkgBZQME\n--sig--\n"},
		{"Outlook Encrypt (message.rpmsg)", `multipart/mixed; boundary="rm"`,
			"--rm\nContent-Type: text/plain; charset=utf-8\n\nThis message is protected with Microsoft Purview Message Encryption.\n--rm\nContent-Type: application/x-microsoft-rpmsg-message; name=\"message.rpmsg\"\nContent-Disposition: attachment; filename=\"message.rpmsg\"\nContent-Transfer-Encoding: base64\n\nduQBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n--rm--\n"},
		{"Proton password-protected", `text/html; charset=utf-8`,
			"<p>Jane sent you a password-protected message.</p>\n<p><a href=\"https://mail.example/eo/abc\">Unlock message</a></p>\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			in := strings.Replace(crlf(customerMail), "Content-Type: text/plain; charset=utf-8", "Content-Type: "+tc.ct, 1)
			in = in[:strings.Index(in, "\r\n\r\n")+4] + crlf(tc.body)
			if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(in)); err != nil {
				t.Fatal(err)
			}
			out := f.sender.out[len(f.sender.out)-1].raw
			if got := header(t, out).Header.Get("Content-Type"); got != tc.ct {
				t.Fatalf("Content-Type changed to %q", got)
			}
			if !strings.Contains(string(out), crlf(tc.body)) {
				t.Fatalf("protected body changed:\n%s", out)
			}
		})
	}
}

// An owner reply the relay can't clean is refused with a reason the owner
// reads in the bounce, never dropped without a word. Outlook's Encrypt
// binds the message to the reply address, so the customer could not open it
// anyway.
func TestAnOwnerReplyLockedByOutlookEncryptIsRefusedWithAReason(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	body := "--rm\nContent-Type: text/plain; charset=utf-8\n\nThis message is protected.\n--rm\nContent-Type: application/x-microsoft-rpmsg-message; name=\"message.rpmsg\"\nContent-Transfer-Encoding: base64\n\nduQBAG93bmVyQGdtYWlsLmV4YW1wbGU=\n--rm--\n"
	raw := strings.Replace(ownerReply(token), `multipart/alternative; boundary="b1"`, `multipart/mixed; boundary="rm"`, 1)
	raw = raw[:strings.Index(raw, "\r\n\r\n")+4] + crlf(body)
	before := len(f.sender.out)
	_, err := f.reply(t, token, f.sign(t, raw))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "Outlook's Encrypt") {
		t.Fatalf("want a refusal that names Outlook's Encrypt, got %v", err)
	}
	if len(f.sender.out) != before {
		t.Fatal("a locked reply was sent to the customer")
	}
}
