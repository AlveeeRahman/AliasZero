package pipe

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/safenet"
)

// The policy host is named by another domain's DNS, so a domain could
// point it at 127.0.0.1, a private network or the cloud metadata address.
// The fetch must refuse to connect there (as the MTA-STS client does since
// P24), not reach it and fail later on the certificate.
func TestPolicyFetchConnectsOnlyToPublicAddresses(t *testing.T) {
	hit := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Write([]byte("v=AZ1\n"))
	}))
	defer srv.Close()
	old := policyURL
	policyURL = func(string) string { return srv.URL + PolicyPath }
	defer func() { policyURL = old }()

	_, err := FetchPolicy(context.Background(), "example.com")
	if !errors.Is(err, safenet.ErrNotPublic) {
		t.Fatalf("fetch from a loopback policy host: err %v, want ErrNotPublic", err)
	}
	if hit {
		t.Fatal("the loopback server got the request")
	}
}
