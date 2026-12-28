package mailhost

import (
	"context"
	"os"
	"testing"
)

// TestStalwartLiveMailChecks turns the checks against forged mail and the
// sending limits on in a real Stalwart server, then checks that a second
// run finds every one in place. It needs ALIASZERO_TEST_STALWART_URL, _USER
// and _SECRET, and changes the server's settings the way the relay does
// when it starts.
func TestStalwartLiveMailChecks(t *testing.T) {
	base := os.Getenv("ALIASZERO_TEST_STALWART_URL")
	if base == "" {
		t.Skip("set ALIASZERO_TEST_STALWART_URL, _USER and _SECRET to test against a Stalwart server")
	}
	if err := CheckURL(base); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := &Stalwart{URL: base, User: os.Getenv("ALIASZERO_TEST_STALWART_USER"), Secret: os.Getenv("ALIASZERO_TEST_STALWART_SECRET")}
	if err := s.EnsureSendLimit(ctx, 20); err != nil {
		t.Fatal(err)
	}
	for run := 1; run <= 2; run++ {
		got, err := s.EnsureMailChecks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 3 {
			t.Fatalf("run %d: %+v", run, got)
		}
		for _, st := range got {
			if !st.OK {
				t.Fatalf("run %d: not in place: %+v", run, st)
			}
		}
	}
}
