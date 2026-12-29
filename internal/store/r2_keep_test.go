package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// keepAll keeps mails of size n from domain d until one no longer fits, and
// returns how many were kept.
func keepAll(t *testing.T, st *Store, d string, n, limit int64) int {
	t.Helper()
	ctx := context.Background()
	kept := 0
	for i := 0; i < 1000; i++ {
		id := fmt.Sprintf("<%d@%s>", i, d)
		ok, err := st.KeepFits(ctx, id, "x@mail."+d, false, n, limit)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return kept
		}
		if _, _, err := st.Quarantine(ctx, id, Held{Alias: "support@example.com", Sender: "x@mail." + d, Raw: []byte(strings.Repeat("a", int(n))), Reason: "shield"}); err != nil {
			t.Fatal(err)
		}
		kept++
	}
	return kept
}

// F12: domains that take turns can't fill the keep folder for everyone. The
// lab's attack, at a thousandth of the size: k01 to k04 keep 20 MB mails and
// k05 to k14 2 MB ones until each is refused, of a 2 GB folder. A sender
// with nothing kept yet still finds room for a 1.5 MB and a 3 MB mail, and
// no one domain takes more than a bounded share.
func TestR2KeepFolderRotation(t *testing.T) {
	st := open(t, t.TempDir()+"/a.db")
	defer st.Close()
	const limit = 2 << 20
	for i := 1; i <= 14; i++ {
		size := int64(2 << 10)
		if i <= 4 {
			size = 20 << 10
		}
		if got := keepAll(t, st, fmt.Sprintf("k%02d.example", i), size, limit); int64(got)*size > limit/4 {
			t.Errorf("k%02d kept %d bytes, over a quarter", i, int64(got)*size)
		}
	}
	// Since round 3 that room is for senders whose domain vouched for them:
	// the domains that took turns here did not (see r3_keep_test.go).
	for i, size := range []int64{1536, 3 << 10} {
		if ok, err := st.KeepFits(context.Background(), fmt.Sprintf("<new%d@x>", i), fmt.Sprintf("jane@new%d.example", i), true, size, limit); err != nil || !ok {
			t.Errorf("a new sender's %d byte mail does not fit: %v", size, err)
		}
	}
	// One of the domains that filled it, with mail kept, finds no room.
	if ok, _ := st.KeepFits(context.Background(), "<again@k01>", "x@mail.k01.example", false, 2<<10, limit); ok {
		t.Error("a domain with mail kept used the room kept for new senders")
	}
}

// F12, no false positive: one ordinary customer who sends many mails with
// files keeps them all, up to a quarter of the folder.
func TestR2KeepFolderOneBusyCustomer(t *testing.T) {
	st := open(t, t.TempDir()+"/a.db")
	defer st.Close()
	const limit = 2 << 20
	// Sealed, a kept mail takes about a third more room than it came with.
	if got := keepAll(t, st, "customer.example", 4<<10, limit); got < 80 {
		t.Errorf("only %d kept", got)
	}
}
