package mailhost

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The panel tells no customer whether another account has a domain here
// beyond what it must: checking a name that isn't in your list gives the
// same answer whether or not it is hosted here, and a customer with no free
// domain slot gets the same answer for every name. A name another account
// has proven is refused with the generic words, without saving a claim that
// could never be proven and would hold the slot. The ownership proof still
// decides who gets a name.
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
	if code, body := f.post(base+"/domains", url.Values{"domain": {"example.test"}}); code != http.StatusBadRequest || !strings.Contains(body, html.EscapeString(takenMsg)) {
		t.Fatalf("adding a proven name: %d\n%s", code, body)
	}
	if strings.Contains(hosted, html.EscapeString(takenMsg)) {
		t.Fatal("checking a name not in the list gives the held-name answer")
	}
	for _, name := range []string{"never-seen.test", "also-new.test"} {
		code, body := f.post(base+"/domains", url.Values{"domain": {name}})
		if code != http.StatusOK || !strings.Contains(body, VerifyName(name)) {
			t.Fatalf("adding %s: %d, ownership record not shown:\n%s", name, code, body)
		}
	}
	// No slot left: a proven name and an unknown one get the same answer.
	_, full1 := f.post(base+"/domains", url.Values{"domain": {"example.test"}})
	_, full2 := f.post(base+"/domains", url.Values{"domain": {"third.test"}})
	if full1 != full2 {
		t.Fatalf("with no free slot a hosted name answers differently:\n%s\n----\n%s", full1, full2)
	}
	// A claim saved before Acme proved the name (inserted here) can't be
	// proven while Acme holds it.
	if _, err := f.store.db.Exec(`INSERT INTO domains (customer_id, name, verify_token, created_at) VALUES (2, 'example.test', 'othertoken', ?)`,
		f.clock.UTC().Format(stamp)); err != nil {
		t.Fatal(err)
	}
	// The claim can't be proven while Acme holds the name, even with the
	// claimant's own record published, and the mail server is untouched.
	f.dns.txt[VerifyName("example.test")] = append(f.dns.txt[VerifyName("example.test")], VerifyValue("othertoken"))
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
