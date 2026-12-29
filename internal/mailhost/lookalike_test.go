package mailhost

import (
	"context"
	"html"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/idna"
)

func aLabel(t *testing.T, u string) string {
	t.Helper()
	a, err := idna.Registration.ToASCII(u)
	if err != nil {
		t.Fatalf("%q: %v", u, err)
	}
	return a
}

// Names are read the IDNA2008 way (UTS 46 nontransitional processing,
// RFC 5891): ß stays ß, so faß.test is its own name, not fass.test, which
// is also what Stalwart stores. Each label must be in one script, with the
// combinations UTS 39 section 5.2 ("highly restrictive") allows for
// Chinese, Japanese and Korean, so a Latin name with one Cyrillic letter
// in it is refused, while a name wholly in Cyrillic, Greek or Japanese is a
// real name and is taken.
func TestValidDomainFollowsIDNA2008AndOneScriptALabel(t *testing.T) {
	if u, err := idna.Registration.ToUnicode("xn--fa-hia.test"); err != nil || u != "faß.test" {
		t.Fatalf("xn--fa-hia.test reads as %q (%v), want faß.test", u, err)
	}
	for u, want := range map[string]bool{
		"faß.test":      true,
		"fránkco.test":  true,
		"пример.рф":     true,
		"аррӏе.test":    true, // all Cyrillic: a real name on its own, see the hosted test
		"παράδειγμα.gr": true,
		"日本語テスト.jp":     true,
		"한국어.kr":        true,
		"pаypal.test":   false, // Latin with a Cyrillic а
		"frаnkco.test":  false,
		"gοogle.test":   false, // Latin with a Greek ο
		"пpимер.рф":     false, // Cyrillic with a Latin p
		"faß-с.test":    false,
	} {
		if got := ValidDomain(aLabel(t, u)); got != want {
			t.Errorf("ValidDomain(%q = %s) = %v, want %v", u, aLabel(t, u), got, want)
		}
	}
}

// A name that only looks like a name proven here, because its letters are
// look-alikes from another script (UTS 39 section 4 confusables, such as
// Cyrillic "аррӏе" for "apple") or ß for ss (which IDNA2003 and UTS 46
// transitional processing turn into ss), is refused with the generic
// words, as a claim on the proven name itself is. A plain ASCII name is
// never refused for looking like another one, so the real owner of
// apple.test can always claim it, and a real Cyrillic name that looks like
// nothing hosted here is taken.
func TestALookAlikeOfAHostedNameIsRefused(t *testing.T) {
	f := newPanel(t)
	ctx := context.Background()
	var err error
	if f.token, err = f.store.AddCustomer(ctx, "Acme", 5, 2, 100); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"apple.test", "fass.test"} {
		f.post("/c/"+f.token+"/domains", url.Values{"domain": {n}})
	}
	for _, n := range []string{"apple.test", "fass.test"} {
		d, err := f.store.Domain(ctx, 1, n)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.Prove(ctx, d, f.clock); err != nil {
			t.Fatal(err)
		}
	}
	grace, err := f.store.AddCustomer(ctx, "Grace", 5, 2, 100)
	if err != nil {
		t.Fatal(err)
	}
	base := "/c/" + grace
	for _, u := range []string{"аррӏе.test", "faß.test", "αpple.test"} {
		a := aLabel(t, u)
		if !ValidDomain(a) && u != "αpple.test" {
			t.Fatalf("%s should be a valid name on its own", u)
		}
		code, body := f.post(base+"/domains", url.Values{"domain": {a}})
		if code != 400 || (!strings.Contains(body, html.EscapeString(takenMsg)) && !strings.Contains(body, html.EscapeString("doesn't look like"))) {
			t.Errorf("%s (%s): %d, want refused", u, a, code)
		}
	}
	for _, u := range []string{"пример.test", "аррӏе.рф"} {
		a := aLabel(t, u)
		if code, body := f.post(base+"/domains", url.Values{"domain": {a}}); code != 200 || !strings.Contains(body, VerifyName(a)) {
			t.Errorf("%s (%s): %d, want taken", u, a, code)
		}
	}
	// A look-alike claimed before the real name was proven can't be proven
	// after it.
	acme, _ := f.store.CustomerByToken(ctx, f.token)
	early, err := f.store.AddDomain(ctx, Customer{ID: grace2(t, f), MaxDomains: 1}, aLabel(t, "ехаmple.test"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.AddDomain(ctx, Customer{ID: acme.ID, MaxDomains: 5}, "example.test"); err != nil {
		t.Fatal(err)
	}
	real, _ := f.store.Domain(ctx, acme.ID, "example.test")
	if err := f.store.Prove(ctx, real, f.clock); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Prove(ctx, early, f.clock); err == nil {
		t.Fatal("a look-alike claimed early was proven after the real name")
	}
}

func grace2(t *testing.T, f *panelFixture) int64 {
	t.Helper()
	tok, err := f.store.AddCustomer(context.Background(), "Early", 1, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := f.store.CustomerByToken(context.Background(), tok)
	return c.ID
}
