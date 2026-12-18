package relay

import (
	"context"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
)

const edgeAR = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example; spf=pass smtp.mailfrom=customer.example; dmarc=pass header.from=customer.example\n"

func forwardedField(t *testing.T, f *fixture) string {
	t.Helper()
	if len(f.sender.out) != 1 {
		t.Fatalf("want one forward, got %d", len(f.sender.out))
	}
	got, _ := authctx.Take(f.sender.out[0].raw)
	return got
}

func TestForwardCarriesTheEdgeResultOnlyWhenSealing(t *testing.T) {
	who := "jane@customer.example"
	for _, seal := range []bool{true, false} {
		f := newFixture(t)
		f.relay.cfg.SealResults = seal
		if _, err := f.relay.Handle(context.Background(), who, "support@example.com", mailFrom(who, "s", edgeAR)); err != nil {
			t.Fatal(err)
		}
		got := forwardedField(t, f)
		want := ""
		if seal {
			want = strings.TrimSpace(strings.TrimPrefix(edgeAR, "Authentication-Results:"))
		}
		if got != want {
			t.Fatalf("seal=%v: field %q, want %q", seal, got, want)
		}
	}
}

func TestOnlyTheEdgesOwnResultIsCarried(t *testing.T) {
	who := "jane@customer.example"
	for name, extra := range map[string]string{
		"sender's own result on top": "Authentication-Results: mx.customer.example; dkim=pass\n" + edgeAR,
		"a second edge claim":        edgeAR + "Authentication-Results: mx.cloudflare.net; dkim=pass; dmarc=pass\n",
		"no result":                  "",
		"a forged private field":     authctx.Header + ": mx.cloudflare.net; dmarc=pass\n",
	} {
		f := newFixture(t)
		f.relay.cfg.SealResults = true
		if _, err := f.relay.Handle(context.Background(), who, "support@example.com", mailFrom(who, "s", extra)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := forwardedField(t, f); got != "" {
			t.Errorf("%s: carried %q", name, got)
		}
	}
}
