package mailhost

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestStalwartLiveTwoCustomersEachMakeSupport runs the panel against a real
// Stalwart server: two customers, each with their own domain, both make a
// mailbox called support. Each must get their own mailbox, mail to one must
// never reach the other, and one customer's password must not open the
// other's mailbox. This is the case that breaks if mailbox names are unique
// across the whole server rather than within each domain, since the panel
// passes Stalwart the local part and the domain's id. It needs the same
// settings as TestStalwartLive.
func TestStalwartLiveTwoCustomersEachMakeSupport(t *testing.T) {
	base := os.Getenv("ALIASZERO_TEST_STALWART_URL")
	smtpAddr := os.Getenv("ALIASZERO_TEST_STALWART_SMTP")
	if base == "" || smtpAddr == "" {
		t.Skip("set ALIASZERO_TEST_STALWART_URL, _USER, _SECRET and _SMTP to test against a Stalwart server")
	}
	if err := CheckURL(base); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := &Stalwart{URL: base, User: os.Getenv("ALIASZERO_TEST_STALWART_USER"), Secret: os.Getenv("ALIASZERO_TEST_STALWART_SECRET")}
	st, err := OpenStore(filepath.Join(t.TempDir(), "mailhost.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dns := &fakeDNS{txt: map[string][]string{}, mx: map[string][]*net.MX{}}
	p := &Panel{Store: st, Backend: s, Resolver: dns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), SendsPerHour: 20}
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()
	post := func(path string, form url.Values) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	stamp := time.Now().UnixNano()
	type customer struct{ name, token, domain, pw string }
	cs := []*customer{
		{name: fmt.Sprintf("Acme %d", stamp), domain: fmt.Sprintf("acme%d.test", stamp), pw: "Acme-support-password-1"},
		{name: fmt.Sprintf("Bolt %d", stamp), domain: fmt.Sprintf("bolt%d.test", stamp), pw: "Bolt-support-password-2"},
	}
	for _, c := range cs {
		if c.token, err = st.AddCustomer(ctx, c.name, 1, 2, 50); err != nil {
			t.Fatal(err)
		}
		pathBase := "/c/" + c.token
		post(pathBase+"/domains", url.Values{"domain": {c.domain}})
		cust, err := st.CustomerByToken(ctx, c.token)
		if err != nil {
			t.Fatal(err)
		}
		d, err := st.Domain(ctx, cust.ID, c.domain)
		if err != nil {
			t.Fatal(err)
		}
		dns.txt[VerifyName(c.domain)] = []string{VerifyValue(d.VerifyToken)}
		// The first check proves ownership and adds the domain to Stalwart,
		// which then makes its DKIM keys in the background.
		post(pathBase+"/domains/"+c.domain+"/check", nil)
		d, _ = st.Domain(ctx, cust.ID, c.domain)
		if d.BackendID == "" {
			t.Fatalf("%s not added to Stalwart", c.domain)
		}
		var zone string
		for i := 0; i < 30 && !hasDKIM(ParseZone(zone)); i++ {
			if zone, err = s.DomainZone(ctx, d.BackendID); err != nil {
				t.Fatal(err)
			}
			if !hasDKIM(ParseZone(zone)) {
				time.Sleep(time.Second)
			}
		}
		dns.publish(zone)
		body := ""
		for i := 0; i < 3 && !strings.Contains(body, "Everything is in place"); i++ {
			time.Sleep(checkEvery + 100*time.Millisecond)
			body = post(pathBase+"/domains/"+c.domain+"/check", nil)
		}
		if !strings.Contains(body, "Everything is in place") {
			t.Fatalf("%s not ready:\n%s", c.domain, body)
		}
		v := url.Values{"local": {"support"}, "password": {c.pw}, "password2": {c.pw}}
		if body := post(pathBase+"/domains/"+c.domain+"/mailboxes", v); !strings.Contains(body, "support@"+c.domain) {
			t.Fatalf("support@%s not made:\n%s", c.domain, body)
		}
	}

	// Mail from outside to each support address lands in that mailbox only.
	subjects := map[string]string{}
	for _, c := range cs {
		subj := fmt.Sprintf("to support at %s %d", c.domain, time.Now().UnixNano())
		subjects[c.domain] = subj
		msg := "From: sender@outside.example\r\nTo: support@" + c.domain + "\r\nSubject: " + subj +
			"\r\nMessage-ID: <" + fmt.Sprint(time.Now().UnixNano()) + "@outside.example>\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\n\r\nHello.\r\n"
		time.Sleep(1100 * time.Millisecond)
		if err := sendSMTP(smtpAddr, "sender@outside.example", []string{"support@" + c.domain}, []byte(msg)); err != nil {
			t.Fatalf("delivery to support@%s: %v", c.domain, err)
		}
	}
	for _, c := range cs {
		user := "support@" + c.domain
		got := ""
		for i := 0; i < 20 && got == ""; i++ {
			if got = findSubject(t, base, user, c.pw, subjects[c.domain]); got == "" {
				time.Sleep(500 * time.Millisecond)
			}
		}
		if got == "" {
			t.Fatalf("mail to %s did not reach it", user)
		}
		for _, other := range cs {
			if other != c && findSubject(t, base, user, c.pw, subjects[other.domain]) != "" {
				t.Fatalf("mail to support@%s reached %s", other.domain, user)
			}
		}
	}
	// One customer's password doesn't open the other's support mailbox.
	if ok := jmapSignIn(base, "support@"+cs[1].domain, cs[0].pw); ok {
		t.Fatalf("support@%s opened with the other customer's password", cs[1].domain)
	}
	if ok := jmapSignIn(base, "support@"+cs[1].domain, cs[1].pw); !ok {
		t.Fatalf("support@%s refused its own password", cs[1].domain)
	}
}

// jmapSignIn reports whether the JMAP session opens with these credentials.
func jmapSignIn(base, user, pw string) bool {
	req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(base, "/")+"/.well-known/jmap", nil)
	req.SetBasicAuth(user, pw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
