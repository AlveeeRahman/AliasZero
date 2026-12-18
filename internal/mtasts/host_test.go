package mtasts

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// The policy URL is built from a domain that comes from mail, so only a
// plain host name may go into it (RFC 8461 section 3.3: the policy host is
// "mta-sts." and the Policy Domain).
func TestOnlyAHostNameBuildsAPolicyURL(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":    "example.com",
		"Example.COM.":   "example.com",
		"bücher.example": "xn--bcher-kva.example",
		"a-b.example":    "a-b.example",
	} {
		if got, err := Host(in); err != nil || got != want {
			t.Errorf("Host(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	if u := URL("bücher.example"); u != "https://mta-sts.xn--bcher-kva.example/.well-known/mta-sts.txt" {
		t.Errorf("URL = %q", u)
	}
	for _, bad := range []string{
		"", ".", "a@b.com", "user:pw@b.com", "b.com:8080", "b.com/x", "b.com?x", "b.com#x", "%41.com", "b%2ecom",
		"a b.com", "a\tb.com", "b.com\r\nHost: evil", "127.0.0.1", "[::1]", "::1", "localhost", "-a.com", "a-.com",
		"a..com", "a.com..", strings.Repeat("a", 64) + ".com", "a.123", "a_b.com", "x.0x7f", "-bücher.example", "bü\u200dcher.example",
		strings.Repeat("a.", 127) + "com",
	} {
		if h, err := Host(bad); !errors.Is(err, ErrNotAHostName) {
			t.Errorf("Host(%q) = %q, %v, want ErrNotAHostName", bad, h, err)
		}
		if u := URL(bad); u != "" {
			t.Errorf("URL(%q) = %q", bad, u)
		}
	}
}

type noRequest struct{ t *testing.T }

func (n noRequest) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("request sent to %s", r.URL)
	return nil, errors.New("no request expected")
}

func TestFetchSendsNothingForADomainThatIsNotAHostName(t *testing.T) {
	c := &http.Client{Transport: noRequest{t}}
	for _, bad := range []string{"evil.example/@x", "evil.example:25", "127.0.0.1", "a@b.example"} {
		if _, err := Fetch(context.Background(), c, bad); !errors.Is(err, ErrNotAHostName) {
			t.Errorf("Fetch(%q): got %v", bad, err)
		}
	}
}
