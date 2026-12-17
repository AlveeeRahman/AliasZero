package relay

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// protonInner is the MIME entity Proton Mail encrypts: multipart/mixed
// around multipart/alternative, HTML first, quoted-printable, with Proton's
// own footer and the owner's address in the signature.
func protonInner(subject string) []byte {
	head := ""
	if subject != "" {
		// Protected headers: the real Subject inside, "..." outside.
		head = "Subject: " + subject + "\n"
	}
	return []byte(crlf(head + `Content-Type: multipart/mixed;boundary=---------------------mixed01

-----------------------mixed01
Content-Type: multipart/alternative;boundary=---------------------alt01

-----------------------alt01
Content-Transfer-Encoding: quoted-printable
Content-Type: text/html;charset=utf-8

<div style=3D"font-family: Arial, sans-serif; font-size: 14px;">Hi, your lis=
ting is live on the site.</div><div><br></div><div>Owner Name &lt;owner@pro=
ton.example&gt;</div><div class=3D"protonmail_signature_block">Sent with <a=
 href=3D"https://proton.me/mail/home">Proton Mail</a> secure email.</div>
-----------------------alt01
Content-Type: text/plain;charset=utf-8
Content-Transfer-Encoding: quoted-printable

Hi, your listing is live on the site.

Owner Name <owner@proton.example>

Sent with Proton Mail secure email.
-----------------------alt01--
-----------------------mixed01--
`))
}

// protonEncrypted wraps data, encrypted to the key to and signed by the
// sender's own key as Proton does, in Proton's PGP/MIME layout.
func protonEncrypted(t *testing.T, to *crypto.Key, inner []byte) (contentType, body string) {
	t.Helper()
	sender := customerKey(t)
	enc, err := crypto.PGP().Encryption().Recipient(to).SigningKey(sender).New()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := enc.Encrypt(inner)
	if err != nil {
		t.Fatal(err)
	}
	armored, err := msg.ArmorBytes()
	if err != nil {
		t.Fatal(err)
	}
	const b = "---------------------9a8c04f1d2b3e6a7c5f0e1d2c3b4a596"
	body = crlf("This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\n" +
		"--" + b + "\n" +
		"Content-Type: application/pgp-encrypted\n" +
		"Content-Description: PGP/MIME version identification\n\n" +
		"Version: 1\n\n" +
		"--" + b + "\n" +
		"Content-Type: application/octet-stream; name=\"encrypted.asc\"\n" +
		"Content-Description: OpenPGP encrypted message\n" +
		"Content-Disposition: inline; filename=\"encrypted.asc\"\n\n" +
		strings.TrimSpace(string(armored)) + "\n\n" +
		"--" + b + "--\n")
	return `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="` + b + `"`, body
}

// relayCert is the key the relay publishes in its Web Key Directory for
// addr, which is the key Proton finds and encrypts to.
func relayCert(t *testing.T, p *pgp.Policy, addr string) *crypto.Key {
	t.Helper()
	cert, err := p.Relay.Cert(addr)
	if err != nil {
		t.Fatal(err)
	}
	k, err := crypto.NewKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// protonStart is a Subject start from the Proton owner to rcpt, encrypted
// to key in PGP/MIME. With hide the Subject is "..." outside and the real
// one is inside.
func protonStart(t *testing.T, key *crypto.Key, rcpt, subject, id string, hide bool) string {
	t.Helper()
	outer, inner := subject, ""
	if hide {
		outer, inner = "...", subject
	}
	ct, body := protonEncrypted(t, key, protonInner(inner))
	return crlf("From: Owner Name <"+supportOwner+">\n"+
		"To: <"+rcpt+">\n"+
		"Subject: "+outer+"\n"+
		"Date: Mon, 30 Nov 2026 08:00:00 +0000\n"+
		"Message-ID: <"+id+">\n"+
		"MIME-Version: 1.0\n"+
		"Content-Type: "+ct+"\n\n") + body
}

// resendLike is an SMTP relay that rebuilds each mail from its text and
// HTML parts, as Resend does, and so refuses mail without one. The error is
// the one Resend gave the live Proton start.
type resendLike struct{ fakeSender }

func (s *resendLike) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	if !hasTextPart(raw) {
		return &textproto.Error{Code: 550, Msg: "Missing `html` or `text` field"}
	}
	return s.fakeSender.Send(ctx, from, rcpt, raw)
}

// hasTextPart reports a text/plain or text/html part outside any encrypted
// part, which is all a service that rebuilds mail can use.
func hasTextPart(raw []byte) bool {
	m, err := Parse(raw)
	if err != nil {
		return false
	}
	var walk func(h textproto.MIMEHeader, body []byte, depth int) bool
	walk = func(h textproto.MIMEHeader, body []byte, depth int) bool {
		mt, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
		switch {
		case mt == "" || mt == "text/plain" || mt == "text/html":
			return true
		case mt == "multipart/encrypted" || depth > 5:
			return false
		case strings.HasPrefix(mt, "multipart/"):
			mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			for {
				p, err := mr.NextRawPart()
				if err != nil {
					return false
				}
				var b bytes.Buffer
				_, _ = b.ReadFrom(p)
				if walk(textproto.MIMEHeader(p.Header), b.Bytes(), depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(m.Header, m.Body, 0)
}

// sendModes runs a test once with the relay sending through an SMTP relay
// that behaves like Resend and once delivering mail itself.
func sendModes(t *testing.T, run func(t *testing.T, f *fixture)) {
	t.Run("relay", func(t *testing.T) {
		f, _ := newInboxFixture(t, true)
		rs := &resendLike{}
		f.relay.send, f.sender = rs, &rs.fakeSender
		run(t, f)
	})
	t.Run("direct", func(t *testing.T) {
		f, _ := newInboxFixture(t, true)
		run(t, f)
	})
}

// checkPlainStart checks the mail the person got from a start: from the
// support address, the Subject without the address, readable text, no PGP
// left and nothing of the owner's mailbox.
func checkPlainStart(t *testing.T, f *fixture, subject string) []byte {
	t.Helper()
	if len(f.sender.out) == 0 {
		t.Fatal("nothing was sent")
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "dan@dan.example" || s.from != "support@example.com" {
		t.Fatalf("envelope %s -> %s", s.from, s.rcpt)
	}
	m := header(t, s.raw)
	if got := m.Header.Get("Subject"); got != subject {
		t.Fatalf("Subject %q, want %q", got, subject)
	}
	if strings.HasPrefix(m.Header.Get("Content-Type"), "multipart/encrypted") || bytes.Contains(s.raw, []byte("BEGIN PGP")) {
		t.Fatalf("the person got mail only the relay could read:\n%s", s.raw)
	}
	if !bytes.Contains(s.raw, []byte("your listing is live")) && !bytes.Contains(s.raw, []byte("your lis=")) {
		t.Fatalf("the text is missing:\n%s", s.raw)
	}
	for _, leak := range []string{supportOwner, "Owner Name", "owner@pro="} {
		if bytes.Contains(s.raw, []byte(leak)) {
			t.Fatalf("leaks %q:\n%s", leak, s.raw)
		}
	}
	return s.raw
}

// The live bug of 2.0: Proton finds the key the relay publishes for the
// support address, encrypts the Subject start to it, and the start reached
// the send step still encrypted. Resend refused it, so Proton bounced it.
func TestProtonSubjectStartEncryptedToTheRelayKeyIsDelivered(t *testing.T) {
	sendModes(t, func(t *testing.T, f *fixture) {
		p := useRelayKey(t, f)
		raw := protonStart(t, relayCert(t, p, "support@example.com"), "support@example.com", "dan@dan.example: Your listing is live", "e1@proton.example", false)
		res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", signNoTime(t, f, raw, protonKeys))
		if err != nil || res != Replied {
			t.Fatalf("got %v %v", res, err)
		}
		out := checkPlainStart(t, f, "Your listing is live")
		if got := header(t, out).Header.Get("Autocrypt"); !strings.HasPrefix(got, "addr=support@example.com;") {
			t.Fatalf("no Autocrypt header for the support address: %q", got)
		}
	})
}

func TestProtonSubjectStartWithAHiddenSubjectIsDelivered(t *testing.T) {
	sendModes(t, func(t *testing.T, f *fixture) {
		p := useRelayKey(t, f)
		raw := protonStart(t, relayCert(t, p, "support@example.com"), "support@example.com", "dan@dan.example: Your listing is live", "e2@proton.example", true)
		res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", signNoTime(t, f, raw, protonKeys))
		if err != nil || res != Replied {
			t.Fatalf("got %v %v", res, err)
		}
		checkPlainStart(t, f, "Your listing is live")
	})
}

// RFC 9788 section 4 shows "[...]" outside in place of a hidden Subject.
func TestSubjectStartWithAnRFC9788HiddenSubjectIsDelivered(t *testing.T) {
	sendModes(t, func(t *testing.T, f *fixture) {
		p := useRelayKey(t, f)
		raw := protonStart(t, relayCert(t, p, "support@example.com"), "support@example.com", "dan@dan.example: Your listing is live", "e9@proton.example", true)
		if !strings.Contains(raw, "Subject: ...\r\n") {
			t.Fatal("test mail has no hidden Subject to replace")
		}
		raw = strings.Replace(raw, "Subject: ...\r\n", "Subject: [...]\r\n", 1)
		res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", signNoTime(t, f, raw, protonKeys))
		if err != nil || res != Replied {
			t.Fatalf("got %v %v", res, err)
		}
		checkPlainStart(t, f, "Your listing is live")
	})
}

func TestEncryptedSubjectStartToTheContactAddressIsDelivered(t *testing.T) {
	sendModes(t, func(t *testing.T, f *fixture) {
		p := useRelayKey(t, f)
		to := "reply+new.support@example.com"
		raw := protonStart(t, relayCert(t, p, to), to, "dan@dan.example: Your listing is live", "e3@proton.example", false)
		res, err := f.relay.Handle(context.Background(), envFrom, to, signNoTime(t, f, raw, protonKeys))
		if err != nil || res != Replied {
			t.Fatalf("got %v %v", res, err)
		}
		checkPlainStart(t, f, "Your listing is live")
	})
}

func TestEncryptedStartAddressMailIsDelivered(t *testing.T) {
	sendModes(t, func(t *testing.T, f *fixture) {
		p := useRelayKey(t, f)
		to := "reply+new.dan=dan.example@example.com"
		raw := protonStart(t, relayCert(t, p, to), to, "Your listing is live", "e4@proton.example", false)
		res, err := f.relay.Handle(context.Background(), envFrom, to, signNoTime(t, f, raw, protonKeys))
		if err != nil || res != Replied {
			t.Fatalf("got %v %v", res, err)
		}
		checkPlainStart(t, f, "Your listing is live")
	})
}

// A start the relay can't open is refused with a reason before anything is
// sent, in every mode: encrypted to a key that is not the relay's, sent
// while the relay key is off, or S/MIME.
func TestEncryptedStartTheRelayCantOpenIsRefusedBeforeAnySend(t *testing.T) {
	other := customerKey(t)
	pub, _ := other.ToPublic()
	smime := crlf("From: Owner Name <" + supportOwner + ">\nTo: <support@example.com>\nSubject: dan@dan.example: Hi\nDate: Mon, 30 Nov 2026 08:00:00 +0000\nMessage-ID: <e7@proton.example>\nMIME-Version: 1.0\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\nMIAGCSqGSIb3DQEHA6CAMIACAQAxggE=\n")
	for name, c := range map[string]struct {
		relayKey bool
		raw      func(*testing.T, *fixture) string
		want     string
	}{
		"another key": {true, func(t *testing.T, f *fixture) string {
			return protonStart(t, pub, "support@example.com", "dan@dan.example: Hi", "e5@proton.example", false)
		}, "encrypt it only to the key AliasZero publishes"},
		"relay key off": {false, func(t *testing.T, f *fixture) string {
			return protonStart(t, pub, "support@example.com", "dan@dan.example: Hi", "e6@proton.example", false)
		}, "Send it without encryption"},
		"S/MIME": {true, func(*testing.T, *fixture) string { return smime }, "can't open this encrypted start mail"},
	} {
		t.Run(name, func(t *testing.T) {
			sendModes(t, func(t *testing.T, f *fixture) {
				if c.relayKey {
					useRelayKey(t, f)
				}
				_, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", signNoTime(t, f, c.raw(t, f), protonKeys))
				var rej Rejected
				if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "can't open this encrypted start mail") || !strings.Contains(rej.Reason, c.want) {
					t.Fatalf("got %v", err)
				}
				if len(f.sender.out) != 0 {
					t.Fatalf("%d mails went out", len(f.sender.out))
				}
			})
		})
	}
}

// Held starts are opened when they are confirmed: an Outlook mailbox with
// two support addresses writes an encrypted Subject start.
func TestAHeldEncryptedStartIsOpenedWhenConfirmed(t *testing.T) {
	_, f := newInboxFixture(t, false)
	p := useRelayKey(t, f)
	ct, body := protonEncrypted(t, relayCert(t, p, "support@example.com"), []byte(crlf("Content-Type: text/plain; charset=utf-8\n\nHi Dan, your listing is live.\n")))
	raw := strings.Replace(subjectStartMail(founderOwner, "support@example.com", "dan@dan.example: Hello", "e8@outlook.com"),
		"Content-Type: text/plain; charset=utf-8\r\n\r\nHello Dan, your listing is live. Write to "+founderOwner+" if not.\r\n",
		"Content-Type: "+ct+"\r\n\r\n"+body, 1)
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", signNoTime(t, f, raw, outlookKeys)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	ns := notes(f, founderOwner)
	if len(ns) != 1 {
		t.Fatalf("want one confirm note, got %d", len(ns))
	}
	yes := signNoTime(t, f, strings.ReplaceAll(confirmMail(confirmAddrIn(t, ns[0]), "<c8@outlook.com>"), "owner@gmail.example", founderOwner), outlookKeys)
	if res, err := f.relay.Handle(context.Background(), envFrom, confirmAddrIn(t, ns[0]), yes); err != nil || res != Replied {
		t.Fatalf("confirm: got %v %v", res, err)
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "dan@dan.example" || bytes.Contains(s.raw, []byte("BEGIN PGP")) || !bytes.Contains(s.raw, []byte("your listing is live")) {
		t.Fatalf("got %s:\n%s", s.rcpt, s.raw)
	}
}

// A person who publishes a key gets an encrypted start encrypted to that
// key, signed by the relay, as replies are.
func TestAnEncryptedStartGoesOnEncryptedToAPersonWithAKey(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	p := useRelayKey(t, f)
	dan := customerKey(t)
	pub, _ := dan.ToPublic()
	armored, _ := pub.Armor()
	if err := f.relay.store.PutKey(context.Background(), "dan@dan.example", pgp.SourceAutocrypt, armored); err != nil {
		t.Fatal(err)
	}
	raw := protonStart(t, relayCert(t, p, "support@example.com"), "support@example.com", "dan@dan.example: Your listing is live", "e9@proton.example", false)
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", signNoTime(t, f, raw, protonKeys)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	out := f.sender.out[len(f.sender.out)-1].raw
	if !strings.HasPrefix(header(t, out).Header.Get("Content-Type"), "multipart/encrypted") {
		t.Fatalf("start not encrypted to the person's key:\n%s", out)
	}
	start := bytes.Index(out, []byte("-----BEGIN PGP MESSAGE-----"))
	end := bytes.Index(out, []byte("-----END PGP MESSAGE-----")) + len("-----END PGP MESSAGE-----")
	dec, _ := crypto.PGP().Decryption().DecryptionKey(dan).New()
	plain, err := dec.Decrypt(out[start:end], crypto.Armor)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain.Bytes(), []byte(supportOwner)) || !bytes.Contains(plain.Bytes(), []byte("listing is live")) {
		t.Fatalf("inner:\n%s", plain.Bytes())
	}
	_ = time.Now
}

// Plain mail is untouched by the change: a plain Proton Subject start and a
// plain reply still go out in both modes.
func TestPlainProtonStartAndReplyStillGoOut(t *testing.T) {
	sendModes(t, func(t *testing.T, f *fixture) {
		useRelayKey(t, f)
		raw := signNoTime(t, f, subjectStartMail(supportOwner, "support@example.com", "dan@dan.example: Hello", "p1@proton.example"), protonKeys)
		if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw); err != nil || res != Replied {
			t.Fatalf("start: got %v %v", res, err)
		}
		if s := f.sender.out[len(f.sender.out)-1]; s.rcpt != "dan@dan.example" || header(t, s.raw).Header.Get("Subject") != "Hello" {
			t.Fatalf("start went to %s", s.rcpt)
		}
		token, _ := forwardTo(t, f, "support@example.com", customerTo("support@example.com"))
		if res, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", replyFrom(t, f, supportOwner, token)); err != nil || res != Replied {
			t.Fatalf("reply: got %v %v", res, err)
		}
		if s := f.sender.out[len(f.sender.out)-1]; s.rcpt != "jane@customer.example" || bytes.Contains(s.raw, []byte(supportOwner)) {
			t.Fatalf("reply went to %s", s.rcpt)
		}
	})
}
