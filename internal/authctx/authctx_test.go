package authctx

import (
	"strings"
	"testing"
)

func TestCleanKeepsOneLineWithItsID(t *testing.T) {
	got := Clean("  mx.cloudflare.net;\r\n\tdkim=pass header.d=example.org;\r\n dmarc=pass ")
	want := "mx.cloudflare.net; dkim=pass header.d=example.org; dmarc=pass"
	if got != want {
		t.Fatalf("Clean = %q, want %q", got, want)
	}
}

func TestCleanRefusesValuesWithoutAnID(t *testing.T) {
	for _, v := range []string{"", "   ", "dkim=pass", "; dkim=pass", strings.Repeat("a", maxLen) + "; x"} {
		if got := Clean(v); got != "" {
			t.Errorf("Clean(%.30q) = %q, want empty", v, got)
		}
	}
}

func TestTakeRemovesEveryCopyAndKeepsTheRest(t *testing.T) {
	raw := "From: a@example.org\r\n" +
		Header + ": mx.cloudflare.net;\r\n dkim=pass\r\n" +
		"Subject: hi\r\n" +
		strings.ToUpper(Header) + ": forged; dkim=pass\r\n" +
		"\r\n" +
		Header + ": body text stays\r\n"
	got, rest := Take([]byte(raw))
	if got != "mx.cloudflare.net; dkim=pass" {
		t.Fatalf("value = %q", got)
	}
	want := "From: a@example.org\r\nSubject: hi\r\n\r\n" + Header + ": body text stays\r\n"
	if string(rest) != want {
		t.Fatalf("rest =\n%q\nwant\n%q", rest, want)
	}
}

func TestTakeWithLFLinesAndNoField(t *testing.T) {
	raw := []byte("From: a@example.org\nSubject: hi\n\nbody\n")
	got, rest := Take(raw)
	if got != "" || string(rest) != string(raw) {
		t.Fatalf("Take changed a message with no field: %q %q", got, rest)
	}
	got, rest = Take([]byte("From: a@example.org\n" + Header + ": mx.example; spf=pass\n\nbody\n"))
	if got != "mx.example; spf=pass" || string(rest) != "From: a@example.org\n\nbody\n" {
		t.Fatalf("LF message: %q %q", got, rest)
	}
}
