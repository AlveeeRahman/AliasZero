package mtasts

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTextUsesCRLFAndParsesBack(t *testing.T) {
	p := Policy{Mode: ModeTesting, MX: []string{"mx1.example.com", "*.mail.example.net"}, MaxAge: 24 * time.Hour}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	want := "version: STSv1\r\nmode: testing\r\nmx: mx1.example.com\r\nmx: *.mail.example.net\r\nmax_age: 86400\r\n"
	if p.Text() != want {
		t.Fatalf("got %q", p.Text())
	}
	got, err := Parse([]byte(strings.ReplaceAll(p.Text(), "\r\n", "\n")))
	if err != nil || got.Mode != p.Mode || len(got.MX) != 2 || got.MaxAge != p.MaxAge {
		t.Fatalf("parse with bare LF: %+v, %v", got, err)
	}
}

func TestBadPolicies(t *testing.T) {
	for _, text := range []string{
		"mode: testing\nmx: a.example.com\nmax_age: 60\n",                       // no version
		"version: STSv1\nmode: strict\nmx: a.example.com\nmax_age: 60\n",        // unknown mode
		"version: STSv1\nmode: enforce\nmax_age: 60\n",                          // no mx
		"version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: 31557601\n", // over a year
		"version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: soon\n",     // not a number
		"version: STSv1\nmode: enforce\nmx: *.*.example.com\nmax_age: 60\n",     // two wildcards
		"version: STSv1\nmode: enforce\nmx: localhost\nmax_age: 60\n",           // not a domain
		"version: STSv1\nmode enforce\nmx: a.example.com\nmax_age: 60\n",        // no colon
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestWildcardMatchesOneLabel(t *testing.T) {
	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{"mx1.example.com", "MX1.example.com.", true},
		{"*.example.com", "mx1.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "mx1.example.org", false},
		{"mx1.example.com", "mx2.example.com", false},
	} {
		if got := Matches(tc.pattern, tc.host); got != tc.want {
			t.Errorf("Matches(%q, %q) = %v", tc.pattern, tc.host, got)
		}
	}
}

func TestRecords(t *testing.T) {
	id := NewID(time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC))
	r, err := Record(id)
	if err != nil || r != "v=STSv1; id=20270102T030405" {
		t.Fatalf("%q %v", r, err)
	}
	if got, err := RecordID(r); err != nil || got != id {
		t.Fatalf("RecordID: %q %v", got, err)
	}
	for _, bad := range []string{"v=STSv1;", "v=STSv1; id=has-dash", "v=STSv2; id=1", "v=STSv1; id=" + strings.Repeat("a", 33)} {
		if _, err := RecordID(bad); err == nil {
			t.Errorf("RecordID accepted %q", bad)
		}
	}
	if _, err := Record("a b"); err == nil {
		t.Error("Record accepted a space")
	}
	rr, err := ReportRecord("mailto:tls-reports@example.com", "https://reports.example.net/tlsrpt")
	if err != nil || rr != "v=TLSRPTv1; rua=mailto:tls-reports@example.com,https://reports.example.net/tlsrpt" {
		t.Fatalf("%q %v", rr, err)
	}
	if got, err := ReportAddresses(rr); err != nil || len(got) != 2 {
		t.Fatalf("ReportAddresses: %v %v", got, err)
	}
	for _, bad := range []string{"tls@example.com", "http://example.com/r", "mailto:nobody"} {
		if _, err := ReportRecord(bad); err == nil {
			t.Errorf("ReportRecord accepted %q", bad)
		}
	}
	if _, err := ReportAddresses("v=TLSRPTv1;"); err == nil {
		t.Error("ReportAddresses accepted a record with no rua")
	}
}

// policyServer serves handler as https://mta-sts.example.com.
func policyServer(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	c := srv.Client()
	tr := c.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: tr.TLSClientConfig.RootCAs, ServerName: "example.com"}
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	c.Transport = tr
	return c
}

func TestFetch(t *testing.T) {
	good := Policy{Mode: ModeEnforce, MX: []string{"*.mx.example.com"}, MaxAge: 7 * 24 * time.Hour}
	c := policyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/mta-sts.txt" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(good.Text()))
	})
	p, err := Fetch(context.Background(), c, "example.com")
	if err != nil || p.Mode != ModeEnforce || !p.Covers("route1.mx.example.com") {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestFetchRefusesWhatSendersRefuse(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.org/", http.StatusFound)
		},
		"not found": http.NotFound,
		"html": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("version: STSv1\nmode: testing\nmx: a.example.com\nmax_age: 60\n"))
		},
		"too big": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(strings.Repeat("x: y\n", 20000)))
		},
	} {
		_, err := Fetch(context.Background(), policyServer(t, h), "example.com")
		if err == nil {
			t.Errorf("%s: fetch succeeded", name)
		}
		if name == "redirect" && !errors.Is(err, ErrRedirect) {
			t.Errorf("redirect: got %v", err)
		}
	}
}

// RFC 8461 section 3.2 says max_age is a non-negative integer, so 0 is a
// valid policy.
func TestZeroMaxAgeIsValid(t *testing.T) {
	p, err := Parse([]byte("version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: 0\n"))
	if err != nil || p.MaxAge != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := Parse([]byte("version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: -1\n")); err == nil {
		t.Fatal("a negative max_age was accepted")
	}
}
