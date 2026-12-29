package mailhost

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stalwartZone is the zone text Stalwart 1.3.1 gave for a test domain, with
// the keys shortened.
const stalwartZone = `v1-ed25519-20261217._domainkey.example.test. IN TXT "v=DKIM1; k=ed25519; h=sha256; p=A/pgzV6cM0BTz4mwZhkWL2NB5+GN8ODE3Xvy/LCbnWA="
v1-rsa-20261217._domainkey.example.test. IN TXT (
    "v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkq"
    "hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuRXC"
)
example.test. IN TXT "v=spf1 mx -all"
example.test. IN MX 10 mail.example.net.
_dmarc.example.test. IN TXT "v=DMARC1; p=reject; rua=mailto:postmaster@example.test"
_imaps._tcp.example.test. IN SRV 0 1 993 mail.example.net.
mta-sts.example.test. IN CNAME mail.example.net.
`

func TestParseZoneReadsStalwartsRecords(t *testing.T) {
	rs := ParseZone(stalwartZone)
	if len(rs) != 7 {
		t.Fatalf("want 7 records, got %d: %+v", len(rs), rs)
	}
	if rs[1].Name != "v1-rsa-20261217._domainkey.example.test" || rs[1].Value != "v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuRXC" {
		t.Fatalf("split RSA record read as %+v", rs[1])
	}
	if rs[3].Type != "MX" || rs[3].Value != "10 mail.example.net" {
		t.Fatalf("MX read as %+v", rs[3])
	}
	if got := ParseZone("a.example. 3600 IN TXT \"x;y\" ; comment\n"); len(got) != 1 || got[0].Value != "x;y" {
		t.Fatalf("TTL, quoted ; and comment: %+v", got)
	}
}

type fakeDNS struct {
	txt map[string][]string
	mx  map[string][]*net.MX
}

func (f *fakeDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	if v, ok := f.txt[n]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: n, IsNotFound: true}
}

func (f *fakeDNS) LookupMX(_ context.Context, n string) ([]*net.MX, error) {
	if v, ok := f.mx[n]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: n, IsNotFound: true}
}

// publish puts every required record of the zone into fake DNS, the way a
// customer would at their DNS provider.
func (f *fakeDNS) publish(zone string) {
	for _, r := range ParseZone(zone) {
		switch r.Type {
		case "TXT":
			f.txt[r.Name] = append(f.txt[r.Name], r.Value)
		case "MX":
			parts := strings.Fields(r.Value)
			f.mx[r.Name] = append(f.mx[r.Name], &net.MX{Host: parts[1] + ".", Pref: 10})
		}
	}
}

func TestCheckZoneNeedsEveryRequiredRecord(t *testing.T) {
	ctx := context.Background()
	dns := &fakeDNS{txt: map[string][]string{}, mx: map[string][]*net.MX{}}
	zone := ParseZone(stalwartZone)
	if Ready(CheckZone(ctx, dns, "example.test", zone)) {
		t.Fatal("ready with nothing published")
	}
	dns.publish(stalwartZone)
	checks := CheckZone(ctx, dns, "example.test", zone)
	if !Ready(checks) {
		t.Fatalf("not ready with everything published: %+v", checks)
	}
	optional := 0
	for _, c := range checks {
		if !c.Required {
			optional++
		}
	}
	if optional != 2 {
		t.Fatalf("want the SRV and CNAME listed as optional, got %d", optional)
	}
	// A DKIM key that differs from the server's is caught.
	dns.txt["v1-rsa-20261217._domainkey.example.test"] = []string{"v=DKIM1; k=rsa; p=OTHER"}
	if Ready(CheckZone(ctx, dns, "example.test", zone)) {
		t.Fatal("ready with a wrong DKIM key")
	}
	dns = &fakeDNS{txt: map[string][]string{}, mx: map[string][]*net.MX{}}
	dns.publish(stalwartZone)
	if !Ready(CheckZone(ctx, dns, "example.test", zone)) {
		t.Fatal("not ready after the right key was put back")
	}
	// SPF: an added sending service is fine, a missing -all or a second SPF
	// record is not.
	dns.txt["mail.example.net"] = []string{"v=spf1 ip4:198.51.100.0/24 -all"} // the added service's own record
	spf := func(v ...string) bool {
		dns.txt["example.test"] = v
		return Ready(CheckZone(ctx, dns, "example.test", zone))
	}
	if !spf("v=spf1 mx include:mail.example.net -all") {
		t.Fatal("refused SPF with an extra sender")
	}
	if !spf("v=spf1 mx ~all", "some-site-verification=abc") {
		t.Fatal("refused SPF with ~all beside another TXT record")
	}
	if spf("v=spf1 mx ?all") || spf("v=spf1 mx +all") || spf("v=spf1 a -all") {
		t.Fatal("accepted SPF that lets anyone send or leaves the server out")
	}
	if spf("v=spf1 mx -all", "v=spf1 include:mail.example.net -all") {
		t.Fatal("accepted two SPF records")
	}
	spf("v=spf1 mx -all")
	// DMARC: the policy must be reject or quarantine, and there must be one record.
	dmarc := func(v ...string) bool {
		dns.txt["_dmarc.example.test"] = v
		return Ready(CheckZone(ctx, dns, "example.test", zone))
	}
	if !dmarc("v=DMARC1; p=quarantine; rua=mailto:dmarc@example.test") {
		t.Fatal("refused p=quarantine")
	}
	if dmarc("v=DMARC1; p=reject", "v=DMARC1; p=reject") {
		t.Fatal("accepted two DMARC records")
	}
	// Records for other domains in a zone are never checked.
	if got := CheckZone(ctx, dns, "other.test", zone); len(got) != 0 {
		t.Fatalf("checked records outside the domain: %+v", got)
	}
}

type fakeBackend struct {
	domains   map[string]string
	mailboxes map[string]int64
	zone      string
	sendLimit int      // the last limit asked for
	limitErr  error    // what EnsureSendLimit returns
	checked   bool     // EnsureMailChecks was called
	checksErr error    // what EnsureMailChecks returns
	locked    []string // the domains LockUserScripts was last given
}

func (f *fakeBackend) EnsureMailChecks(context.Context) ([]Setting, error) {
	if f.checksErr != nil {
		return nil, f.checksErr
	}
	f.checked = true
	return []Setting{{Name: "a check", OK: true}}, nil
}

func (f *fakeBackend) LockUserScripts(_ context.Context, ids []string) ([]string, error) {
	f.locked = append([]string(nil), ids...)
	return nil, nil
}

func (f *fakeBackend) EnsureSendLimit(_ context.Context, perHour int) error {
	if f.limitErr != nil {
		return f.limitErr
	}
	f.sendLimit = perHour
	return nil
}

func (f *fakeBackend) EnsureDomain(_ context.Context, name string) (string, error) {
	if id, ok := f.domains[name]; ok {
		return id, nil
	}
	id := "d" + name
	f.domains[name] = id
	return id, nil
}

func (f *fakeBackend) DomainZone(context.Context, string) (string, error) { return f.zone, nil }

func (f *fakeBackend) CreateMailbox(_ context.Context, local, domainID, _ string, quota int64) (string, error) {
	if f.sendLimit == 0 {
		return "", errors.New("mailbox made before the sending limit was set")
	}
	if !f.checked {
		return "", errors.New("mailbox made before the mail checks were turned on")
	}
	f.mailboxes[local+"@"+domainID] = quota
	return "m" + local, nil
}

type panelFixture struct {
	p     *Panel
	t     *testing.T
	srv   *httptest.Server
	store *Store
	dns   *fakeDNS
	be    *fakeBackend
	token string
	clock time.Time
}

func newPanel(t *testing.T) *panelFixture {
	st, err := OpenStore(filepath.Join(t.TempDir(), "mailhost.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &panelFixture{t: t, store: st, clock: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC),
		dns: &fakeDNS{txt: map[string][]string{}, mx: map[string][]*net.MX{}},
		be:  &fakeBackend{domains: map[string]string{}, mailboxes: map[string]int64{}, zone: stalwartZone}}
	f.token, err = st.AddCustomer(context.Background(), "Acme", 1, 2, 100)
	if err != nil {
		t.Fatal(err)
	}
	p := &Panel{Store: st, Backend: f.be, Resolver: f.dns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return f.clock }, SendsPerHour: 20}
	f.p = p
	f.srv = httptest.NewServer(p.Handler())
	t.Cleanup(f.srv.Close)
	return f
}

func (f *panelFixture) post(path string, form url.Values) (int, string) {
	f.t.Helper()
	f.clock = f.clock.Add(time.Minute)
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestPanelTakesADomainFromOwnershipToMailboxes(t *testing.T) {
	f := newPanel(t)
	base := "/c/" + f.token
	if code, _ := f.post(base+"/domains", url.Values{"domain": {"Example.TEST"}}); code != http.StatusOK {
		t.Fatalf("add domain: %d", code)
	}
	// Before ownership is proven, the mail server is never touched.
	if _, body := f.post(base+"/domains/example.test/check", nil); !strings.Contains(body, "ownership record isn") {
		t.Fatalf("check without ownership:\n%s", body)
	}
	if len(f.be.domains) != 0 {
		t.Fatal("domain added to the mail server before ownership was proven")
	}
	// Mailboxes wait for the DNS records.
	if code, _ := f.post(base+"/domains/example.test/mailboxes", url.Values{"local": {"jane"}, "password": {"a-long-password"}, "password2": {"a-long-password"}}); code != http.StatusBadRequest {
		t.Fatalf("mailbox before DNS: %d", code)
	}
	d, _ := f.store.Domain(context.Background(), 1, "example.test")
	f.dns.txt[VerifyName("example.test")] = []string{VerifyValue(d.VerifyToken)}
	if _, body := f.post(base+"/domains/example.test/check", nil); !strings.Contains(body, "Some records are missing") {
		t.Fatalf("check with ownership only:\n%s", body)
	}
	if f.be.domains["example.test"] == "" {
		t.Fatal("proven domain not added to the mail server")
	}
	f.dns.publish(stalwartZone)
	if _, body := f.post(base+"/domains/example.test/check", nil); !strings.Contains(body, "Everything is in place") {
		t.Fatalf("check with every record:\n%s", body)
	}
	pw := url.Values{"password": {"a-long-password"}, "password2": {"a-long-password"}}
	for _, bad := range []url.Values{
		{"local": {"bad name"}, "password": pw["password"], "password2": pw["password2"]},
		{"local": {"jane"}, "password": {"short"}, "password2": {"short"}},
		{"local": {"jane"}, "password": {"a-long-password"}, "password2": {"another-password"}},
	} {
		if code, _ := f.post(base+"/domains/example.test/mailboxes", bad); code != http.StatusBadRequest {
			t.Fatalf("bad mailbox %v accepted: %d", bad, code)
		}
	}
	for _, local := range []string{"jane", "support"} {
		v := url.Values{"local": {local}, "password": pw["password"], "password2": pw["password2"]}
		if code, body := f.post(base+"/domains/example.test/mailboxes", v); code != http.StatusOK || !strings.Contains(body, local+"@example.test") {
			t.Fatalf("mailbox %s: %d\n%s", local, code, body)
		}
	}
	// RFC 8314 section 3 recommends implicit TLS between mail apps and the
	// server: IMAP on 993 (3.2), submission on 465 (3.3), with STARTTLS on
	// 587 kept for the transition (3.3). The host comes from the MX record.
	_, page := f.post(base+"/domains/example.test/check", nil)
	for _, want := range []string{"Mail app settings", "<code>mail.example.net</code>, port <code>993</code>, SSL/TLS",
		"<code>mail.example.net</code>, port <code>465</code>, SSL/TLS", "<code>587</code> with STARTTLS", "<code>support@example.test</code>"} {
		if !strings.Contains(page, want) {
			t.Fatalf("mail app settings lack %q:\n%s", want, page)
		}
	}
	if f.be.mailboxes["jane@dexample.test"] != 100<<20 {
		t.Fatalf("quota not passed to the mail server: %v", f.be.mailboxes)
	}
	if f.be.sendLimit != 20 {
		t.Fatalf("sending limit %d passed to the mail server, want 20", f.be.sendLimit)
	}
	// The allowance holds.
	v := url.Values{"local": {"third"}, "password": pw["password"], "password2": pw["password2"]}
	if _, body := f.post(base+"/domains/example.test/mailboxes", v); !strings.Contains(body, "as many mailboxes as your plan allows") {
		t.Fatalf("third mailbox over a limit of 2:\n%s", body)
	}
	if _, body := f.post(base+"/domains", url.Values{"domain": {"second.test"}}); !strings.Contains(body, "as many domains as your plan allows") {
		t.Fatalf("second domain over a limit of 1:\n%s", body)
	}
}

// A mailbox is never made while the mail server's sending limit can't be
// set, so no mailbox can send without one.
func TestNoMailboxWithoutTheSendingLimit(t *testing.T) {
	f := newPanel(t)
	base := "/c/" + f.token
	f.post(base+"/domains", url.Values{"domain": {"example.test"}})
	d, _ := f.store.Domain(context.Background(), 1, "example.test")
	f.dns.txt[VerifyName("example.test")] = []string{VerifyValue(d.VerifyToken)}
	f.dns.publish(stalwartZone)
	if _, body := f.post(base+"/domains/example.test/check", nil); !strings.Contains(body, "Everything is in place") {
		t.Fatalf("domain not ready:\n%s", body)
	}
	f.be.limitErr = errors.New("stalwart down")
	v := url.Values{"local": {"jane"}, "password": {"a-long-password"}, "password2": {"a-long-password"}}
	if _, body := f.post(base+"/domains/example.test/mailboxes", v); !strings.Contains(body, "isn&#39;t ready to make mailboxes") {
		t.Fatalf("mailbox without a sending limit:\n%s", body)
	}
	if len(f.be.mailboxes) != 0 {
		t.Fatalf("mailbox made without a sending limit: %v", f.be.mailboxes)
	}
	// The reservation was dropped, so the same name works once the server is back.
	f.be.limitErr = nil
	if _, body := f.post(base+"/domains/example.test/mailboxes", v); strings.Contains(body, "already exists") || len(f.be.mailboxes) != 1 {
		t.Fatalf("mailbox after the server came back: %v\n%s", f.be.mailboxes, body)
	}
}

func TestADomainWithOnlyAnEd25519KeyIsNotReady(t *testing.T) {
	ed := `a._domainkey.example.test. IN TXT "v=DKIM1; k=ed25519; p=AAAA"`
	if hasDKIM(ParseZone(ed)) {
		t.Fatal("an Ed25519 key alone counted as enough")
	}
	if !hasDKIM(ParseZone(ed + "\n" + `b._domainkey.example.test. IN TXT "v=DKIM1; p=MIIB"`)) {
		t.Fatal("an RSA key without k= (the default) not counted")
	}
}

func TestPanelRefusesWrongLinksAndOtherSites(t *testing.T) {
	f := newPanel(t)
	resp, err := http.Get(f.srv.URL + "/c/not-a-real-link")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong link: %d", resp.StatusCode)
	}
	resp, _ = http.Get(f.srv.URL + "/c/" + f.token)
	resp.Body.Close()
	for _, h := range []string{"Content-Security-Policy", "Referrer-Policy", "X-Frame-Options"} {
		if resp.Header.Get(h) == "" {
			t.Fatalf("panel page lacks %s", h)
		}
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("panel page may be cached")
	}
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/c/"+f.token+"/domains", strings.NewReader("domain=evil.test"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", resp.StatusCode)
	}
	if ds, _ := f.store.Domains(context.Background(), 1); len(ds) != 0 {
		t.Fatal("cross-site post added a domain")
	}
}

func TestCheckURLKeepsTheSecretOffPlainHTTP(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://mail.example.com": true, "http://127.0.0.1:8080": true, "http://localhost:8080": true,
		"http://mail.example.com": false, "ftp://x": false, "mail.example.com": false,
	} {
		if (CheckURL(raw) == nil) != ok {
			t.Fatalf("CheckURL(%q) ok=%v", raw, !ok)
		}
	}
}

func TestLoadConfigIsOffByDefault(t *testing.T) {
	c, err := LoadConfig(func(string) string { return "" }, "/var/lib/aliaszero/aliaszero.db")
	if err != nil || c.Enabled {
		t.Fatalf("default: %+v %v", c, err)
	}
	env := map[string]string{"ALIASZERO_MAILHOST": "stalwart", "ALIASZERO_STALWART_URL": "http://mail.example.com"}
	if _, err := LoadConfig(func(k string) string { return env[k] }, "/x/a.db"); err == nil {
		t.Fatal("plain http Stalwart address accepted")
	}
	env = map[string]string{"ALIASZERO_MAILHOST": "stalwart", "ALIASZERO_STALWART_URL": "https://mail.example.com",
		"ALIASZERO_STALWART_SECRET_FILE": "/etc/aliaszero/stalwart.secret", "ALIASZERO_MAILHOST_PUBLIC_URL": "https://panel.example.com/"}
	c, err = LoadConfig(func(k string) string { return env[k] }, "/var/lib/aliaszero/aliaszero.db")
	if err != nil || c.DBPath != "/var/lib/aliaszero/mailhost.db" || c.PublicURL != "https://panel.example.com" || c.MaxMailboxes != 5 || c.SendsPerHour != 20 {
		t.Fatalf("stalwart mode: %+v %v", c, err)
	}
}
