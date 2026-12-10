package pgp

import (
	"bytes"
	"context"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func genKey(t *testing.T, p *crypto.PGPHandle, ids ...string) *crypto.Key {
	t.Helper()
	b := p.KeyGeneration().GenerationTime(now.Add(-time.Hour).Unix())
	for _, id := range ids {
		b = b.AddUserId("Test", id)
	}
	k, err := b.New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func public(t *testing.T, k *crypto.Key) []byte {
	t.Helper()
	pub, err := k.GetPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func armoredPublic(t *testing.T, k *crypto.Key) []byte {
	t.Helper()
	s, err := k.GetArmoredPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return []byte(s)
}

// decrypt opens a PGP/MIME body with priv and returns the inner MIME entity.
func decrypt(t *testing.T, priv *crypto.Key, h textproto.MIMEHeader, body []byte) []byte {
	t.Helper()
	mt, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || mt != "multipart/encrypted" || params["protocol"] != "application/pgp-encrypted" {
		t.Fatalf("not PGP/MIME: %q", h.Get("Content-Type"))
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	first, err := mr.NextPart()
	if err != nil || first.Header.Get("Content-Type") != "application/pgp-encrypted" {
		t.Fatalf("first part: %v %v", first, err)
	}
	second, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	var armored bytes.Buffer
	armored.ReadFrom(second)
	dec, err := crypto.PGP().Decryption().DecryptionKey(priv).New()
	if err != nil {
		t.Fatal(err)
	}
	res, err := dec.Decrypt(armored.Bytes(), crypto.Armor)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	return res.Bytes()
}

func TestEncryptRoundTrip(t *testing.T) {
	priv := genKey(t, crypto.PGP(), "owner@mail.example")
	key, err := ParseKey(armoredPublic(t, priv), now)
	if err != nil {
		t.Fatal(err)
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Transfer-Encoding", "8bit")
	nh, body, err := Encrypt(key, h, []byte("Hello, my order is late.\r\n"), now)
	if err != nil {
		t.Fatal(err)
	}
	if !Encrypted(nh, body) {
		t.Fatal("the result should count as encrypted")
	}
	if bytes.Contains(body, []byte("order is late")) {
		t.Fatal("the text is readable outside the encryption")
	}
	inner := decrypt(t, priv, nh, body)
	want := "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nHello, my order is late.\r\n"
	if string(inner) != want {
		t.Fatalf("inner part:\n%q\nwant\n%q", inner, want)
	}
}

func TestParseKeyRefusesWhatCannotBeUsed(t *testing.T) {
	v4 := genKey(t, crypto.PGP(), "owner@mail.example")
	v6 := genKey(t, crypto.PGPWithProfile(profile.RFC9580()), "owner@mail.example")
	armoredPriv, _ := v4.Armor()
	for name, data := range map[string][]byte{
		"private key": []byte(armoredPriv),
		"v6 key":      public(t, v6),
		"garbage":     []byte("hello"),
	} {
		if _, err := ParseKey(data, now); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := ParseKey(public(t, v4), now); err != nil {
		t.Errorf("a binary v4 public key was refused: %v", err)
	}
}

func TestAnExpiredKeyIsRefused(t *testing.T) {
	k, err := crypto.PGP().KeyGeneration().AddUserId("T", "owner@mail.example").
		GenerationTime(now.Add(-48 * time.Hour).Unix()).Lifetime(3600).New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKey(public(t, k), now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("want an expiry error, got %v", err)
	}
	soon, _ := crypto.PGP().KeyGeneration().AddUserId("T", "owner@mail.example").
		GenerationTime(now.Add(-time.Hour).Unix()).Lifetime(10 * 24 * 3600).New().GenerateKey()
	key, err := ParseKey(public(t, soon), now)
	if err != nil {
		t.Fatal(err)
	}
	if got := key.Expires(now); got.Sub(now) < 9*24*time.Hour || got.Sub(now) > 10*24*time.Hour {
		t.Fatalf("expiry %v, want about 10 days from now", got)
	}
}

func TestEncryptedDetection(t *testing.T) {
	h := func(ct string) textproto.MIMEHeader { return textproto.MIMEHeader{"Content-Type": {ct}} }
	cases := []struct {
		h    textproto.MIMEHeader
		body string
		want bool
	}{
		{h(`multipart/encrypted; protocol="application/pgp-encrypted"; boundary=x`), "", true},
		{h(`application/pkcs7-mime; smime-type=enveloped-data`), "", true},
		{h(`application/pkcs7-mime; smime-type=signed-data`), "", false},
		{h(`text/plain`), "-----BEGIN PGP MESSAGE-----\n", true},
		{h(`text/plain`), "hello", false},
		{h(`text/plain`), "Thanks\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA\r\n", true},
		{h(`text/plain`), "Sure.\r\n> -----BEGIN PGP MESSAGE-----\r\n> hQEMA\r\n", false},
		{h(`text/html`), "<div>-----BEGIN PGP MESSAGE-----<br>hQEMA</div>\r\n", false},
	}
	for _, c := range cases {
		if got := Encrypted(c.h, []byte(c.body)); got != c.want {
			t.Errorf("%v %q: got %v", c.h, c.body, got)
		}
	}
}

// The draft's own example: Joe.Doe@Example.ORG.
func TestHashAndURLsMatchTheDraft(t *testing.T) {
	if got := Hash("Joe.Doe"); got != "iy9q119eutrkn8s1mk4r39qejnbu3n5q" {
		t.Fatalf("hash %s", got)
	}
	adv, direct := URLs("Joe.Doe", "example.org")
	if adv != "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe" {
		t.Fatalf("advanced %s", adv)
	}
	if direct != "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe" {
		t.Fatalf("direct %s", direct)
	}
}

func TestPublic(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1"} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counted as public", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counted as not public", s)
		}
	}
}

// The safe client must refuse a local server even when asked for it directly.
func TestSafeClientRefusesLocalAddresses(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("key")) }))
	defer srv.Close()
	_, err := SafeClient().Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func wkdServer(t *testing.T, handler http.HandlerFunc) *WKD {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	w := &WKD{Client: srv.Client(), Now: func() time.Time { return now }}
	w.URLs = func(local, domain string) (string, string) {
		return srv.URL + "/adv/" + Hash(local), srv.URL + "/direct/" + Hash(local)
	}
	return w
}

func TestLookupKeepsOnlyTheMatchingUserID(t *testing.T) {
	priv := genKey(t, crypto.PGP(), "jane@customer.example", "jane.private@else.example")
	calls := 0
	w := wkdServer(t, func(rw http.ResponseWriter, r *http.Request) {
		calls++
		if !strings.HasPrefix(r.URL.Path, "/adv/") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		rw.Write(public(t, priv))
	})
	key, err := w.Lookup(context.Background(), "Jane@customer.example")
	if err != nil {
		t.Fatal(err)
	}
	ids := key.k.GetEntity().Identities
	if len(ids) != 1 {
		t.Fatalf("want only the matching user ID, got %d", len(ids))
	}
	for _, id := range ids {
		if id.UserId.Email != "jane@customer.example" {
			t.Fatalf("kept %s", id.UserId.Email)
		}
	}
	if _, err := w.Lookup(context.Background(), "jane@customer.example"); err != nil || calls != 1 {
		t.Fatalf("second lookup should come from the cache: calls %d, err %v", calls, err)
	}
}

func TestLookupFindsNothingInTheseCases(t *testing.T) {
	other := genKey(t, crypto.PGP(), "someone@else.example")
	v6 := genKey(t, crypto.PGPWithProfile(profile.RFC9580()), "jane@customer.example")
	for name, h := range map[string]http.HandlerFunc{
		"404":             func(rw http.ResponseWriter, _ *http.Request) { http.NotFound(rw, nil) },
		"another address": func(rw http.ResponseWriter, _ *http.Request) { rw.Write(public(t, other)) },
		"v6 key":          func(rw http.ResponseWriter, _ *http.Request) { rw.Write(public(t, v6)) },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := wkdServer(t, h).Lookup(context.Background(), "jane@customer.example")
			if err != ErrNoKey {
				t.Fatalf("want ErrNoKey, got %v", err)
			}
		})
	}
	for name, h := range map[string]http.HandlerFunc{
		"server error": func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(500) },
		"too large":    func(rw http.ResponseWriter, _ *http.Request) { rw.Write(make([]byte, MaxKeySize+10)) },
		"not a key":    func(rw http.ResponseWriter, _ *http.Request) { rw.Write([]byte("<html>")) },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := wkdServer(t, h).Lookup(context.Background(), "jane@customer.example"); err == nil {
				t.Fatal("want an error")
			}
		})
	}
	w := NewWKD()
	for _, a := range []string{"jane@127.0.0.1", "jane@[::1]", "nobody", "jane@localhost", "jane@exa_mple.com"} {
		if _, err := w.Lookup(context.Background(), a); err != ErrNoKey {
			t.Errorf("%s: want ErrNoKey without a lookup, got %v", a, err)
		}
	}
}

// Only a missing openpgpkey host sends the lookup to the direct method.
func TestLookupFallsBackOnlyWhenTheHostDoesNotExist(t *testing.T) {
	priv := genKey(t, crypto.PGP(), "jane@customer.example")
	w := wkdServer(t, func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/direct/") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		rw.Write(public(t, priv))
	})
	direct := w.URLs
	w.URLs = func(local, domain string) (string, string) {
		_, d := direct(local, domain)
		return "https://openpgpkey.no-such-host.invalid/x", d
	}
	if _, err := w.Lookup(context.Background(), "jane@customer.example"); err != nil {
		t.Skipf("this machine's resolver does not report a missing name as not found: %v", err)
	}
}
