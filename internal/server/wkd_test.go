package server

import (
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
)

type fakeKeys struct{ asked string }

func (f *fakeKeys) Cert(addr string) ([]byte, error) {
	f.asked = addr
	if addr == "broken@example.com" {
		return nil, errors.New("no key")
	}
	return []byte("cert for " + addr), nil
}

func wkdServer(k *fakeKeys) *Server {
	return &Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), WKD: &WKD{
		Keys:    k,
		Domains: []string{"example.com", "second.example"},
		Serve: func(l, d string) bool {
			if d == "second.example" {
				return l == "help"
			}
			return l == "support" || l == "broken" || (strings.HasPrefix(l, "reply+") && len(l) == 26)
		},
		Fixed: map[string]string{pgp.Hash("support"): "support", pgp.Hash("help"): "help"},
	}}
}

func TestWKDServesOnlyTheRelaysAddresses(t *testing.T) {
	reply := "reply+abcdefghijklmnopqrst"
	cases := []struct {
		name, path string
		code       int
		addr       string
	}{
		{"alias, direct, no l", "/.well-known/openpgpkey/hu/" + pgp.Hash("support"), 200, "support@example.com"},
		{"alias, advanced", "/.well-known/openpgpkey/example.com/hu/" + pgp.Hash("support"), 200, "support@example.com"},
		{"reply address with l", "/.well-known/openpgpkey/hu/" + pgp.Hash(reply) + "?l=" + url.QueryEscape(reply), 200, reply + "@example.com"},
		{"reply address in capitals", "/.well-known/openpgpkey/hu/" + pgp.Hash(reply) + "?l=" + url.QueryEscape(strings.ToUpper(reply)), 200, reply + "@example.com"},
		{"reply address without l", "/.well-known/openpgpkey/hu/" + pgp.Hash(reply), 404, ""},
		{"l that does not match the hash", "/.well-known/openpgpkey/hu/" + pgp.Hash(reply) + "?l=support", 404, ""},
		{"someone else's address", "/.well-known/openpgpkey/hu/" + pgp.Hash("owner") + "?l=owner", 404, ""},
		{"another domain", "/.well-known/openpgpkey/other.example/hu/" + pgp.Hash("support"), 404, ""},
		{"second domain, advanced", "/.well-known/openpgpkey/second.example/hu/" + pgp.Hash("help"), 200, "help@second.example"},
		{"address not on that domain", "/.well-known/openpgpkey/second.example/hu/" + pgp.Hash("support"), 404, ""},
		{"key error", "/.well-known/openpgpkey/hu/" + pgp.Hash("broken") + "?l=broken", 503, ""},
		// U+017F LONG S lowers to itself in Unicode but must not stand for s.
		{"look-alike l", "/.well-known/openpgpkey/hu/" + pgp.Hash("\u017fupport") + "?l=" + url.QueryEscape("\u017fupport"), 404, ""},
		{"Kelvin sign l", "/.well-known/openpgpkey/hu/" + pgp.Hash("\u212aelp") + "?l=" + url.QueryEscape("\u212aelp"), 404, ""},
		{"policy, direct", "/.well-known/openpgpkey/policy", 200, ""},
		{"policy, advanced", "/.well-known/openpgpkey/example.com/policy", 200, ""},
	}
	for _, tc := range cases {
		k := &fakeKeys{}
		w := httptest.NewRecorder()
		wkdServer(k).Routes().ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
		if w.Code != tc.code {
			t.Errorf("%s: code %d, want %d", tc.name, w.Code, tc.code)
			continue
		}
		if tc.addr != "" {
			if k.asked != tc.addr || w.Header().Get("Content-Type") != "application/octet-stream" || w.Body.String() != "cert for "+tc.addr {
				t.Errorf("%s: asked %q, type %q", tc.name, k.asked, w.Header().Get("Content-Type"))
			}
		}
		if tc.code == 200 && w.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("%s: no CORS header", tc.name)
		}
	}
}

func TestWKDDirectLookupFollowsTheHost(t *testing.T) {
	for host, want := range map[string]string{"second.example": "help@second.example", "SECOND.example:443": "help@second.example", "unknown.example": ""} {
		k := &fakeKeys{}
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/.well-known/openpgpkey/hu/"+pgp.Hash("help"), nil)
		req.Host = host
		wkdServer(k).Routes().ServeHTTP(w, req)
		if want == "" && w.Code != 404 || want != "" && (w.Code != 200 || k.asked != want) {
			t.Errorf("%s: code %d, asked %q", host, w.Code, k.asked)
		}
	}
}

func TestNoWKDRoutesWhenTheRelayKeyIsOff(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).Routes().ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/openpgpkey/policy", nil))
	if w.Code != 404 {
		t.Fatalf("code %d", w.Code)
	}
}

// Current is read on every lookup, so a domain added while the service runs
// is served at once.
func TestWKDFollowsDomainsAddedWhileRunning(t *testing.T) {
	k := &fakeKeys{}
	s := wkdServer(k)
	added := false
	s.WKD.Current = func() ([]string, map[string]string) {
		if !added {
			return []string{"example.com"}, map[string]string{pgp.Hash("support"): "support"}
		}
		return []string{"example.com", "second.example"}, map[string]string{pgp.Hash("support"): "support", pgp.Hash("help"): "help"}
	}
	path := "/.well-known/openpgpkey/second.example/hu/" + pgp.Hash("help")
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != 404 {
		t.Fatalf("before the domain was added: code %d", w.Code)
	}
	added = true
	w = httptest.NewRecorder()
	s.Routes().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != 200 || k.asked != "help@second.example" {
		t.Fatalf("after: code %d, asked %q", w.Code, k.asked)
	}
}
