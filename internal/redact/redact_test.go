package redact

import (
	"errors"
	"strings"
	"testing"
)

func TestNothingPersonalSurvives(t *testing.T) {
	if got := Email("jane.doe@customer.example"); got != "j***@customer.example" {
		t.Fatalf("Email: %q", got)
	}
	if got := Token("k3j5abcdefghijklmnop"); got != "k3j5…" {
		t.Fatalf("Token: %q", got)
	}
	got := Err(errors.New("smtp rcpt: 550 5.1.1 <jane@customer.example> unknown, reply+k3j5abcdefghijklmnop@buildforpeople.dev"))
	for _, leak := range []string{"jane@", "k3j5abcdefghijklmnop"} {
		if strings.Contains(got, leak) {
			t.Fatalf("leaks %q: %s", leak, got)
		}
	}
	if Email("not an address") != "***" || Err(nil) != "" {
		t.Fatal("edge cases")
	}
}
