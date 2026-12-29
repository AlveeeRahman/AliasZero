package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
)

// Mail that proved no sender domain can name any domain in its envelope at
// no cost. Forged copies that claim a customer's domain must not use up the
// share that domain's own proven mail keeps, and made-up domains taking
// turns must not fill the folder for everyone.
func TestSafeShareCountsOnlyProvenDomains(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	const max = 10000
	add := func(sh SafeShare, size int64) {
		t.Helper()
		id, _ := NewSafeID()
		if err := s.AddSafeCopy(ctx, id, sh, SafeCopy{ID: id, Kind: "forward", Reason: "refused", Size: size}); err != nil {
			t.Fatal(err)
		}
	}
	// Forged senders that claim gmail.example fill what they can.
	for i := 0; ; i++ {
		sh := SafeShare{Addr: fmt.Sprintf("attacker%d@gmail.example", i)}
		if r, err := s.SafeFits(ctx, sh, 450, max); err != nil {
			t.Fatal(err)
		} else if r != SafeRoomOK {
			if r != SafeRoomUnproven {
				t.Fatalf("forged senders stopped by %v, want the unproven part", r)
			}
			break
		}
		add(sh, 450)
		if i > 100 {
			t.Fatal("forged senders never stop")
		}
	}
	// The real customer of that domain, whose mail proved it, still fits.
	if r, _ := s.SafeFits(ctx, SafeShare{Addr: "jane@gmail.example", Domain: "gmail.example"}, 450, max); r != SafeRoomOK {
		t.Fatalf("a proven sender of the forged domain: %v", r)
	}
	// Made-up domains taking turns share the same part, and leave the rest.
	if r, _ := s.SafeFits(ctx, SafeShare{Addr: "a@made-up-1.example"}, 450, max); r != SafeRoomUnproven {
		t.Fatalf("a made-up domain got fresh room: %v", r)
	}
	if r, _ := s.SafeFits(ctx, SafeShare{Addr: "dana@outlook.example", Domain: "outlook.example"}, 450, max); r != SafeRoomOK {
		t.Fatalf("another proven customer: %v", r)
	}
	// A forged copy of a proven address does not use that address's share.
	add(SafeShare{Addr: "jane@gmail.example", Domain: "gmail.example"}, 900)
	if r, _ := s.SafeFits(ctx, SafeShare{Addr: "jane@gmail.example", Domain: "gmail.example"}, 50, max); r != SafeRoomOK {
		t.Fatalf("the proven address within its tenth: %v", r)
	}
}
