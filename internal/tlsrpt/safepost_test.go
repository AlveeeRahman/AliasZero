package tlsrpt

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/safenet"
)

// A recipient domain names its own rua, so it can point the report at the
// sender's own machine. The default client must not connect there.
func TestPostRefusesAPrivateRUA(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/tlsrpt")
	err := Post(context.Background(), nil, u, []byte("x"))
	if !errors.Is(err, safenet.ErrNotPublic) {
		t.Fatalf("err = %v, want ErrNotPublic", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the private endpoint got %d requests", hits.Load())
	}
}

// A public endpoint that redirects (here to a second server standing in for
// an internal one) must not be followed, even with a client that would.
func TestPostFollowsNoRedirect(t *testing.T) {
	var inside atomic.Int32
	internal := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { inside.Add(1) }))
	defer internal.Close()
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/x", http.StatusFound)
	}))
	defer front.Close()
	c := front.Client()
	c.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	u, _ := url.Parse(front.URL + "/tlsrpt")
	err := Post(context.Background(), c, u, []byte("x"))
	if err == nil {
		t.Fatal("a redirect answer counted as delivered")
	}
	if inside.Load() != 0 {
		t.Fatalf("the redirect was followed: %d requests", inside.Load())
	}
}
