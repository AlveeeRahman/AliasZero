package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

// signedTimes signs raw n times for domain, with selectors s0..s(n-1).
func signedTimes(t *testing.T, raw string, domain string, n int) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	out := []byte(raw)
	for i := 0; i < n; i++ {
		var b bytes.Buffer
		if err := dkim.Sign(&b, bytes.NewReader(out), &dkim.SignOptions{Domain: domain, Selector: fmt.Sprintf("s%d", i), Signer: key,
			HeaderKeys: []string{"From", "To", "Subject", "Date", "Message-ID"}}); err != nil {
			t.Fatal(err)
		}
		out = b.Bytes()
	}
	return out
}

// r2-mail N6: a stranger's mail with five signatures over a large body made
// the relay hash the body five times. Only signatures aligned with the From
// domain are verified, at most two of them.
func TestR3DKIMWorkForAStrangersMailIsBounded(t *testing.T) {
	body := strings.Repeat("x", 1<<20) + "\r\n"
	raw := crlf("From: eve@attacker.example\nTo: reply+abcdefghijklmnopqrst@example.com\nSubject: hi\nDate: Mon, 30 Nov 2026 07:00:00 +0000\nMessage-ID: <e1@attacker.example>\n\n") + body
	signed := signedTimes(t, raw, "attacker.example", 5)
	var calls atomic.Int32
	lookup := func(name string) ([]string, error) { calls.Add(1); return nil, errors.New("no key") }
	if _, err := verifyOwner(signed, "attacker.example", lookup); err == nil {
		t.Fatal("verified")
	}
	if n := calls.Load(); n > maxAligned {
		t.Errorf("%d signatures verified, want at most %d", n, maxAligned)
	}
	// Signatures of another domain are not verified at all.
	calls.Store(0)
	_, _ = verifyOwner(signed, "victim.example", lookup)
	if n := calls.Load(); n != 0 {
		t.Errorf("%d signatures of another domain verified", n)
	}
}

// r2-mail N7: DKIM key lookups have a timeout of their own, and one for all
// the lookups of a mail, so a name server that answers just before the
// resolver gives up can't hold the relay that long per signature.
func TestR3DKIMLookupsHaveTheirOwnTimeout(t *testing.T) {
	old, oldT, oldB := txtResolver, dkimLookupTimeout, dkimLookupBudget
	t.Cleanup(func() { txtResolver, dkimLookupTimeout, dkimLookupBudget = old, oldT, oldB })
	dkimLookupTimeout, dkimLookupBudget = 50*time.Millisecond, 120*time.Millisecond
	txtResolver = slowResolver{}
	raw := crlf("From: eve@attacker.example\nTo: x@example.com\nSubject: hi\nDate: Mon, 30 Nov 2026 07:00:00 +0000\nMessage-ID: <e2@attacker.example>\n\nhi\n")
	signed := signedTimes(t, raw, "attacker.example", 2)
	start := time.Now()
	_, err := verifyOwner(signed, "attacker.example", nil)
	if err == nil {
		t.Fatal("verified")
	}
	if d := time.Since(start); d > 400*time.Millisecond {
		t.Errorf("verification took %v, want the lookup budget", d)
	}
}

type slowResolver struct{}

func (slowResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(10 * time.Second):
		return nil, errors.New("late")
	}
}
