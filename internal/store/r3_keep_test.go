package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// keepEach keeps one mail of size n from each sender until one no longer
// fits, and returns how many were kept.
func keepEach(t *testing.T, st *Store, senders []string, verified bool, n, limit int64) int {
	t.Helper()
	ctx := context.Background()
	kept := 0
	for i, s := range senders {
		id := fmt.Sprintf("<%d.%v.%d.%s>", i, verified, n, s)
		ok, err := st.KeepFits(ctx, id, s, verified, n, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue
		}
		if _, added, err := st.Quarantine(ctx, id, Held{Alias: "support@example.com", Sender: s, Raw: []byte(strings.Repeat("a", int(n))), Reason: "shield", Verified: verified}); err != nil || !added {
			t.Fatal(err, added)
		}
		kept++
	}
	return kept
}

// F12: senders whose domain did not vouch for them can forge any domain at
// no cost, so taking turns over fresh domains they could still drain the
// keep folder. A part of it is kept for senders whose domain passed DMARC
// with an aligned DKIM signature, which a forger can't use. At a thousandth
// of the size: 25 KB mails stand for 25 MB ones, of a 2 MB folder.
func TestR3KeepFolderReserveForVerified(t *testing.T) {
	st := open(t, t.TempDir()+"/a.db")
	defer st.Close()
	const limit = 2 << 20
	var forged []string
	for i := 0; i < 400; i++ {
		forged = append(forged, fmt.Sprintf("x@k%03d.example", i))
	}
	for round := int64(0); round < 4; round++ {
		keepEach(t, st, forged, false, 25<<10+round, limit)
	}
	var real []string
	for i := 0; i < 8; i++ {
		real = append(real, fmt.Sprintf("jane@customer%d.example", i))
	}
	if got := keepEach(t, st, real, true, 25<<10, limit); got != len(real) {
		t.Errorf("only %d of %d verified customers' mails fit after the forged ones", got, len(real))
	}
}

// F12: free names under a dynamic DNS service on the public suffix list
// count as one domain: the service's.
func TestR3DynamicDNSNamesShareOneShare(t *testing.T) {
	st := open(t, t.TempDir()+"/a.db")
	defer st.Close()
	const limit = 2 << 20
	var names []string
	for i := 0; i < 400; i++ {
		names = append(names, fmt.Sprintf("x@n%03d.duckdns.org", i))
	}
	for _, verified := range []bool{false, true} {
		if got := int64(keepEach(t, st, names, verified, 4<<10, limit)) * 4 << 10; got > limit/4 {
			t.Errorf("verified %v: names under one service kept %d bytes, over a quarter", verified, got)
		}
	}
}

// F12, no false positive: verified and unverified ordinary customers keep
// their mail in a folder that is not full.
func TestR3KeepFolderOrdinary(t *testing.T) {
	st := open(t, t.TempDir()+"/a.db")
	defer st.Close()
	const limit = 2 << 20
	for i, verified := range []bool{false, true, false, true} {
		if got := keepEach(t, st, []string{fmt.Sprintf("a@shop%d.example", i), fmt.Sprintf("b@shop%d.example", i)}, verified, 30<<10, limit); got != 2 {
			t.Errorf("customer %d: %d kept", i, got)
		}
	}
}
