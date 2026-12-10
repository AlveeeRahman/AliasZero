package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

// useRelayKey turns on the relay's own key for f.
func useRelayKey(t *testing.T, f *fixture) *pgp.Policy {
	t.Helper()
	rk, err := pgp.OpenRelayKey(context.Background(), f.relay.store, "support@example.com", 10*24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &pgp.Policy{Relay: rk, Keys: f.relay.store}
	f.relay.cfg.PGP = p
	return p
}

func customerKey(t *testing.T) *crypto.Key {
	t.Helper()
	k, err := crypto.PGPWithProfile(profile.RFC4880()).KeyGeneration().
		AddUserId("Jane Doe", "jane@customer.example").
		GenerationTime(time.Now().Add(-time.Hour).Unix()).New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func publicBytes(t *testing.T, k *crypto.Key) []byte {
	t.Helper()
	pub, err := k.ToPublic()
	if err != nil {
		t.Fatal(err)
	}
	b, err := pub.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// encryptedReply is the owner's reply encrypted with PGP/MIME to the key
// the relay publishes for the reply address, as Proton Mail does after a
// Web Key Directory lookup. The inner text names the owner's address.
func encryptedReply(t *testing.T, p *pgp.Policy, token string) string {
	t.Helper()
	cert, err := p.Relay.Cert("reply+" + token + "@example.com")
	if err != nil {
		t.Fatal(err)
	}
	key, err := pgp.ParseKey(cert, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	inner := textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}}
	h, body, err := pgp.Encrypt(key, inner, []byte("Yes, it runs on ESP32-S3.\r\n\r\n-- \r\nOwner Name <owner@gmail.example>\r\n"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(ownerReply(token), `multipart/alternative; boundary="b1"`, h.Get("Content-Type"), 1)
	return raw[:strings.Index(raw, "\r\n\r\n")+4] + string(body)
}

func TestReplyEncryptedToTheRelayIsOpenedAndCleaned(t *testing.T) {
	f := newFixture(t)
	useRelayKey(t, f)
	token := f.forward(t)
	if got := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Autocrypt"); !strings.HasPrefix(got, "addr=reply+"+token+"@example.com;") {
		t.Fatalf("forward has no Autocrypt header for the reply address: %q", got)
	}
	p := f.relay.cfg.PGP.(*pgp.Policy)
	res, err := f.reply(t, token, f.sign(t, encryptedReply(t, p, token)))
	if err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	out := string(f.sender.out[len(f.sender.out)-1].raw)
	if strings.Contains(out, "owner@gmail.example") {
		t.Fatalf("the owner's address reached the customer:\n%s", out)
	}
	if !strings.Contains(out, "runs on ESP32-S3") {
		t.Fatalf("the reply text is missing:\n%s", out)
	}
	if strings.Contains(out, "BEGIN PGP MESSAGE") {
		t.Fatalf("with no customer key the reply should go out as plain text:\n%s", out)
	}
	if got := header(t, []byte(out)).Header.Get("Autocrypt"); !strings.HasPrefix(got, "addr=support@example.com;") {
		t.Fatalf("reply has no Autocrypt header for the support address: %q", got)
	}
}

func TestReplyIsEncryptedAndSignedForAKnownCustomerKey(t *testing.T) {
	f := newFixture(t)
	p := useRelayKey(t, f)
	cust := customerKey(t)
	pub, _ := cust.ToPublic()
	armored, _ := pub.Armor()
	if err := f.relay.store.PutKey(context.Background(), "jane@customer.example", pgp.SourceAutocrypt, armored); err != nil {
		t.Fatal(err)
	}
	token := f.forward(t)
	if res, err := f.reply(t, token, f.sign(t, encryptedReply(t, p, token))); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	out := f.sender.out[len(f.sender.out)-1].raw
	m := header(t, out)
	if !strings.HasPrefix(m.Header.Get("Content-Type"), "multipart/encrypted") {
		t.Fatalf("reply not encrypted to the customer:\n%s", out)
	}
	start := bytes.Index(out, []byte("-----BEGIN PGP MESSAGE-----"))
	end := bytes.Index(out, []byte("-----END PGP MESSAGE-----")) + len("-----END PGP MESSAGE-----")
	cert, _ := p.Relay.Cert("support@example.com")
	relayPub, err := crypto.NewKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := crypto.PGP().Decryption().DecryptionKey(cust).VerificationKey(relayPub).New()
	plain, err := dec.Decrypt(out[start:end], crypto.Armor)
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.SignatureError(); err != nil {
		t.Fatalf("relay signature: %v", err)
	}
	if !bytes.Contains(plain.Bytes(), []byte("runs on ESP32-S3")) || bytes.Contains(plain.Bytes(), []byte("owner@gmail.example")) {
		t.Fatalf("inner text:\n%s", plain.Bytes())
	}
}

func TestEncryptedReplyRefusedWhenTheCustomerHasNoKeyAndPlainIsOff(t *testing.T) {
	f := newFixture(t)
	p := useRelayKey(t, f)
	p.RefusePlain = true
	token := f.forward(t)
	sent := len(f.sender.out)
	_, err := f.reply(t, token, f.sign(t, encryptedReply(t, p, token)))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "ALIASZERO_PGP_REPLY_FALLBACK") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if len(f.sender.out) != sent {
		t.Fatal("a refused reply was sent")
	}
}

func TestEncryptedReplyTheRelayCantOpenIsRefusedByDefault(t *testing.T) {
	for _, relayKey := range []bool{false, true} {
		f := newFixture(t)
		if relayKey {
			useRelayKey(t, f)
		}
		token := f.forward(t)
		raw := strings.Replace(ownerReply(token), `multipart/alternative; boundary="b1"`, `application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`, 1)
		raw = raw[:strings.Index(raw, "\r\n\r\n")+4] + crlf("MIAGCSqGSIb3DQEHA6CAMIACAQAxggFowner@gmail.example\n")
		sent := len(f.sender.out)
		_, err := f.reply(t, token, f.sign(t, raw))
		var rej Rejected
		if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "can't open this encrypted reply") {
			t.Fatalf("relay key %v: want a refusal, got %v", relayKey, err)
		}
		if strings.Contains(rej.Reason, "key AliasZero publishes") != relayKey {
			t.Fatalf("relay key %v: the bounce should mention the published key only when there is one: %s", relayKey, rej.Reason)
		}
		if len(f.sender.out) != sent {
			t.Fatal("a refused reply was sent")
		}
	}
}

func TestCustomerMailEncryptedToTheRelayReachesTheOwnerReadable(t *testing.T) {
	f := newFixture(t)
	p := useRelayKey(t, f)
	cert, _ := p.Relay.Cert("support@example.com")
	key, err := pgp.ParseKey(cert, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h, body, err := pgp.Encrypt(key, textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}}, []byte("Our server key is attached.\r\n"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	in := strings.Replace(crlf(customerMail), "Content-Type: text/plain; charset=utf-8", "Content-Type: "+h.Get("Content-Type"), 1)
	in = in[:strings.Index(in, "\r\n\r\n")+4] + string(body)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(in)); err != nil {
		t.Fatal(err)
	}
	out := f.sender.out[len(f.sender.out)-1].raw
	m := header(t, out)
	if !strings.Contains(string(out), "Our server key is attached.") {
		t.Fatalf("the owner got mail they can't read:\n%s", out)
	}
	if !strings.Contains(m.Header.Get("X-Aliaszero-Pgp"), "decrypted by the relay") {
		t.Fatalf("no note on the decrypted forward: %q", m.Header.Get("X-Aliaszero-Pgp"))
	}
}

// A customer's Autocrypt key is learnt from mail that passed DMARC, and a
// later plain reply is encrypted to it when the header says mutual.
func TestCustomerAutocryptKeyIsLearnt(t *testing.T) {
	for _, dmarc := range []string{"pass", "fail"} {
		f := newFixture(t)
		useRelayKey(t, f)
		cust := customerKey(t)
		keydata := base64.StdEncoding.EncodeToString(publicBytes(t, cust))
		in := "Authentication-Results: mx.cloudflare.net; dmarc=" + dmarc + " header.from=customer.example\n" +
			"Autocrypt: addr=jane@customer.example; prefer-encrypt=mutual; keydata=" + keydata + "\n" + customerMail
		if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(in))); err != nil {
			t.Fatal(err)
		}
		token := replyAddr.FindStringSubmatch(header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Reply-To"))[1]
		if res, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil || res != Replied {
			t.Fatalf("got %v %v", res, err)
		}
		ct := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("Content-Type")
		encrypted := strings.HasPrefix(ct, "multipart/encrypted")
		if encrypted != (dmarc == "pass") {
			t.Fatalf("dmarc=%s: reply encrypted = %v", dmarc, encrypted)
		}
	}
}
