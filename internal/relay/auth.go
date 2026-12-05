package relay

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

// LookupTXT resolves DNS TXT records. Tests pass a stub.
type LookupTXT func(domain string) ([]string, error)

// VerifyOwner reports whether raw carries a valid DKIM signature from the
// domain of its From address (relaxed alignment, as DMARC uses). A reply that
// fails this could have been written by anyone who knows the reply address.
func VerifyOwner(raw []byte, fromDomain string, lookup LookupTXT) error {
	_, err := verifyOwner(raw, fromDomain, lookup)
	return err
}

// maxSignatures is how many DKIM signatures one message may carry. Each one
// costs a DNS query, and a real reply has one or two. Mail with more is
// refused.
const maxSignatures = 5

// verifyOwner also returns the aligned signature, so the caller can tell
// which headers the owner's provider vouched for and when it signed.
func verifyOwner(raw []byte, fromDomain string, lookup LookupTXT) (*dkim.Verification, error) {
	opts := &dkim.VerifyOptions{MaxVerifications: maxSignatures}
	if lookup != nil {
		opts.LookupTXT = lookup
	}
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(raw), opts)
	if errors.Is(err, dkim.ErrTooManySignatures) {
		return nil, fmt.Errorf("dkim: more than %d signatures", maxSignatures)
	}
	if err != nil {
		return nil, fmt.Errorf("dkim: %w", err)
	}
	if len(vs) == 0 {
		return nil, fmt.Errorf("dkim: no signature")
	}
	var seen []string
	for _, v := range vs {
		if v.Err != nil {
			seen = append(seen, v.Domain+" (invalid)")
			continue
		}
		if !signsFrom(v.HeaderKeys) {
			seen = append(seen, v.Domain+" (From not signed)")
			continue
		}
		if aligned(v.Domain, fromDomain) {
			return v, nil
		}
		seen = append(seen, v.Domain+" (not aligned)")
	}
	return nil, fmt.Errorf("dkim: no aligned signature for %s: %s", fromDomain, strings.Join(seen, ", "))
}

func signsFrom(keys []string) bool { return signs(keys, "from") }

func signs(keys []string, name string) bool {
	for _, k := range keys {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return true
		}
	}
	return false
}

// aligned is relaxed DMARC alignment without a public suffix list: the
// signing domain equals the From domain or one is a subdomain of the other,
// and the shorter one still has a dot (so "com" never aligns with anything).
func aligned(d, from string) bool {
	d, from = strings.ToLower(strings.TrimSuffix(d, ".")), strings.ToLower(strings.TrimSuffix(from, "."))
	if d == from {
		return true
	}
	short, long := d, from
	if len(short) > len(long) {
		short, long = long, short
	}
	return strings.Contains(short, ".") && strings.HasSuffix(long, "."+short)
}
