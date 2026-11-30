package relay

import (
	"bytes"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

var pgpNow = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func pgpKey(t *testing.T, email string) (*crypto.Key, *pgp.Key) {
	t.Helper()
	priv, err := crypto.PGP().KeyGeneration().AddUserId("T", email).GenerationTime(pgpNow.Add(-time.Hour).Unix()).
		Lifetime(30 * 24 * 3600).New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := priv.GetArmoredPublicKey()
	key, err := pgp.ParseKey([]byte(pub), pgpNow)
	if err != nil {
		t.Fatal(err)
	}
	return priv, key
}

// openPGPMIME decrypts a sent PGP/MIME message and returns its inner entity.
func openPGPMIME(t *testing.T, priv *crypto.Key, raw []byte) string {
	t.Helper()
	m := header(t, raw)
	mt, params, _ := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if mt != "multipart/encrypted" {
		t.Fatalf("not encrypted: %q", m.Header.Get("Content-Type"))
	}
	mr := multipart.NewReader(bytes.NewReader(m.Body), params["boundary"])
	mr.NextPart()
	part, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	var armored bytes.Buffer
	armored.ReadFrom(part)
	dec, _ := crypto.PGP().Decryption().DecryptionKey(priv).New()
	res, err := dec.Decrypt(armored.Bytes(), crypto.Armor)
	if err != nil {
		t.Fatal(err)
	}
	return string(res.Bytes())
}

func TestForwardsAreEncryptedToTheOwnerKey(t *testing.T) {
	f := newFixture(t)
	priv, key := pgpKey(t, "owner@gmail.example")
	f.relay.cfg.PGP = &pgp.Policy{OwnerKey: key, Now: func() time.Time { return pgpNow }}
	f.forward(t)
	out := f.sender.out[len(f.sender.out)-1].raw
	if bytes.Contains(out, []byte("ESP32")) {
		t.Fatal("the customer's text is readable in the forward")
	}
	m := header(t, out)
	if got := m.Header.Get("X-AliasZero-PGP"); !strings.HasPrefix(got, "encrypted to "+key.Fingerprint()) {
		t.Fatalf("X-AliasZero-PGP %q", got)
	}
	if !replyAddr.MatchString(m.Header.Get("Reply-To")) || m.Header.Get("Subject") != "Question about GlassVGL" {
		t.Fatalf("the outer header must still thread the reply: %v", m.Header)
	}
	if inner := openPGPMIME(t, priv, out); !strings.Contains(inner, "Hello, does it work on ESP32?") || !strings.HasPrefix(inner, "Content-Type: text/plain; charset=utf-8\r\n") {
		t.Fatalf("inner part:\n%s", inner)
	}
}

// A key that has run out since start must not stop mail: the forward goes
// out plain and says why.
func TestAnExpiredOwnerKeyForwardsPlainWithAWarning(t *testing.T) {
	f := newFixture(t)
	_, key := pgpKey(t, "owner@gmail.example")
	f.relay.cfg.PGP = &pgp.Policy{OwnerKey: key, Now: func() time.Time { return pgpNow.Add(60 * 24 * time.Hour) }}
	f.forward(t)
	out := f.sender.out[len(f.sender.out)-1].raw
	if !bytes.Contains(out, []byte("Hello, does it work on ESP32?")) {
		t.Fatal("the forward should be sent plain")
	}
	if got := header(t, out).Header.Get("X-AliasZero-PGP"); !strings.Contains(got, "not encrypted") || !strings.Contains(got, "expired") {
		t.Fatalf("X-AliasZero-PGP %q", got)
	}
}

func wkdFor(t *testing.T, h http.HandlerFunc) *pgp.WKD {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return &pgp.WKD{Client: srv.Client(), Now: func() time.Time { return pgpNow },
		URLs: func(local, domain string) (string, string) { return srv.URL + "/a", srv.URL + "/d" }}
}

// A customer who publishes a key gets an encrypted reply, cleaned of the
// owner's address before it was encrypted.
func TestRepliesAreEncryptedToAPublishedCustomerKey(t *testing.T) {
	f := newFixture(t)
	priv, _ := pgpKey(t, "jane@customer.example")
	pub, _ := priv.GetPublicKey()
	f.relay.cfg.PGP = &pgp.Policy{Now: func() time.Time { return pgpNow },
		WKD: wkdFor(t, func(w http.ResponseWriter, _ *http.Request) { w.Write(pub) })}
	token := f.forward(t)
	raw := strings.Replace(ownerReply(token), "Yes, it runs on ESP32-S3.", "Yes, it runs on ESP32-S3. Mail owner@gmail.example any time.", 1)
	if res, err := f.reply(t, token, f.sign(t, raw)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	out := f.sender.out[len(f.sender.out)-1].raw
	if bytes.Contains(out, []byte("ESP32-S3")) {
		t.Fatal("the reply text is readable outside the encryption")
	}
	inner := openPGPMIME(t, priv, out)
	if !strings.Contains(inner, "ESP32-S3") || strings.Contains(inner, "owner@gmail.example") {
		t.Fatalf("inner part should hold the cleaned reply:\n%s", inner)
	}
}

// When the lookup fails or finds nothing, the reply still goes, as plain mail.
func TestAFailedKeyLookupStillSendsTheReply(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"no key":       func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) },
		"server error": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.relay.cfg.PGP = &pgp.Policy{WKD: wkdFor(t, h), Now: func() time.Time { return pgpNow }}
			token := f.forward(t)
			if res, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil || res != Replied {
				t.Fatalf("got %v %v", res, err)
			}
			if out := f.sender.out[len(f.sender.out)-1].raw; !bytes.Contains(out, []byte("Yes, it runs on ESP32-S3.")) {
				t.Fatalf("want a plain reply:\n%s", out)
			}
		})
	}
}
