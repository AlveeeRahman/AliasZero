package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/tlsrpt"
)

// TLS report counts outlive a restart, add up per day and session, stay
// sealed on disk, and go once dropped.
func TestTLSCountsSurviveARestartAndStaySealed(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "az.db")
	st := open(t, path)
	ok := tlsrpt.Session{Policy: tlsrpt.Policy{Type: tlsrpt.PolicySTS, Domain: "secret-customer.example", MXHost: []string{"mx.secret-customer.example"}}, MX: "mx.secret-customer.example"}
	bad := ok
	bad.Result = tlsrpt.CertificateExpired
	for _, s := range []tlsrpt.Session{ok, ok, bad} {
		if err := st.AddTLSSession(ctx, "2026-12-17", s); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddTLSSession(ctx, "2026-12-18", ok); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st = open(t, path)
	rows, err := st.TLSCountsBefore(ctx, "2026-12-18")
	if err != nil || len(rows) != 2 {
		t.Fatalf("got %+v %v", rows, err)
	}
	var n int64
	for _, r := range rows {
		if r.Day != "2026-12-17" || r.Policy.Domain != "secret-customer.example" {
			t.Fatalf("row %+v", r)
		}
		if r.Result == "" {
			n = r.N
		}
	}
	if n != 2 {
		t.Fatalf("successful sessions: %d", n)
	}
	if err := st.DropTLSCounts(ctx, []string{rows[0].ID, rows[1].ID}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := st.TLSCountsBefore(ctx, "2026-12-19"); len(rows) != 1 || rows[0].Day != "2026-12-18" {
		t.Fatalf("after drop: %+v", rows)
	}
	st.Close()
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "secret-customer") {
		t.Fatal("the recipient domain is readable on disk")
	}
}
