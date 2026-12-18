package pipe

import (
	"context"
	"errors"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
)

// A domain that is not a plain host name never reaches the policy URL, and
// the pipe treats it as a domain with no policy.
func TestPolicyFetchRefusesADomainThatIsNotAHostName(t *testing.T) {
	old := policyURL
	policyURL = func(h string) string {
		t.Errorf("policy URL built for %q", h)
		return old(h)
	}
	defer func() { policyURL = old }()
	for _, bad := range []string{"evil.example/@x", "evil.example:443", "10.0.0.1", "a@b.example", "a b.example"} {
		if _, err := FetchPolicy(context.Background(), bad); !errors.Is(err, mtasts.ErrNotAHostName) {
			t.Errorf("%q: got %v", bad, err)
		}
	}
}
