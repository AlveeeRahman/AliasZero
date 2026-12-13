package main

import (
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/spam"
)

// With no ALIASZERO_SPAM_URL the relay gets a nil interface, so its check
// is off rather than calling a nil scanner.
func TestSpamCheckerIsNilWhenOff(t *testing.T) {
	if c := spamChecker(config.Config{}); c != nil {
		t.Fatalf("got %#v", c)
	}
	c, ok := spamChecker(config.Config{SpamURL: "http://127.0.0.1:11333"}).(*spam.Rspamd)
	if !ok || c.URL != "http://127.0.0.1:11333" {
		t.Fatalf("got %#v", c)
	}
}
