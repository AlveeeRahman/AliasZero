package mailhost

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The panel tells no customer whether another account has a domain here:
// adding a name someone else proved looks the same as adding a new one, and
// checking a name that isn't in your list gives the same answer whether or
// not it is hosted here. The ownership proof still decides who gets it.
func TestThePanelDoesNotSayWhetherADomainIsHostedHere(t *testing.T) {
	f := newPanel(t)
	readyDomain(t, f) // Acme proves and sets up example.test
	ctx := context.Background()
	other, err := f.store.AddCustomer(ctx, "Other", 2, 2, 100)
	if err != nil {
		t.Fatal(err)
	}
	base := "/c/" + other
	_, hosted := f.post(base+"/domains/example.test/check", nil)
	_, unknown := f.post(base+"/domains/never-seen.test/check", nil)
	if hosted != unknown {
		t.Fatalf("checking a hosted name answers differently from an unknown one:\n%s\n----\n%s", hosted, unknown)
	}
	for _, name := range []string{"example.test", "never-seen.test"} {
		code, body := f.post(base+"/domains", url.Values{"domain": {name}})
		if code != http.StatusOK || !strings.Contains(body, VerifyName(name)) {
			t.Fatalf("adding %s: %d, ownership record not shown:\n%s", name, code, body)
		}
		if strings.Contains(body, "already") || strings.Contains(body, "Another account") {
			t.Fatalf("adding %s says it is hosted here:\n%s", name, body)
		}
	}
	// The claim can't be proven while Acme holds the name, even with the
	// claimant's own record published, and the mail server is untouched.
	d, err := f.store.Domain(ctx, 2, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	f.dns.txt[VerifyName("example.test")] = append(f.dns.txt[VerifyName("example.test")], VerifyValue(d.VerifyToken))
	if _, body := f.post(base+"/domains/example.test/check", nil); strings.Contains(body, "Everything is in place") || strings.Contains(body, "Some records are missing") {
		t.Fatalf("a second account proved a name another holds:\n%s", body)
	}
	if len(f.be.domains) != 1 {
		t.Fatalf("mail server got %d domains, want 1", len(f.be.domains))
	}
	// Adding your own domain twice says so, which tells you nothing new.
	if _, body := f.post(base+"/domains", url.Values{"domain": {"never-seen.test"}}); !strings.Contains(body, "already in your list") {
		t.Fatalf("adding your own domain twice:\n%s", body)
	}
}

// With the public address set, a form is taken only from that exact origin:
// scheme, host and port. A page served over http on the same host name is a
// different origin (RFC 6454 section 4) and is refused.
func TestOriginMustMatchThePublicAddress(t *testing.T) {
	f := newPanel(t)
	f.p.PublicURL = "https://panel.example.test"
	for _, tc := range []struct {
		origin string
		ok     bool
	}{
		{"https://panel.example.test", true},
		{"https://PANEL.example.test", true},
		{"https://panel.example.test:443", true},
		{"http://panel.example.test", false},
		{"https://panel.example.test:8443", false},
		{"https://evil.example.test", false},
		{"null", false},
	} {
		req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/c/"+f.token+"/domains", strings.NewReader("domain=x.test"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", tc.origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if (resp.StatusCode != http.StatusForbidden) != tc.ok {
			t.Errorf("Origin %s: status %d, want allowed=%v", tc.origin, resp.StatusCode, tc.ok)
		}
	}
}
