package relay

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

// F12: forged senders that take turns over fresh domains fill the part of
// the keep folder open to senders that were not verified, and no more. A
// customer whose domain passed DMARC with an aligned DKIM signature still
// gets mail with a file through, its original kept.
func TestR3KeepFolderKeepsRoomForVerifiedSenders(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Clean, f.relay.cfg.Shield = inProcess, ShieldOn
	old := keepLimit
	keepLimit = 12 * int64(len(withFile("f0", "Hello", "run.bat", "echo")))
	defer func() { keepLimit = old }()
	waiting := 0
	for i := range 60 {
		d := fmt.Sprintf("flood%02d.example", i)
		raw := bytes.ReplaceAll(withFile(fmt.Sprintf("f%d", i), "Hello", "run.bat", "echo"), []byte("customer.example"), []byte(d))
		if _, err := f.relay.Handle(t.Context(), "x@"+d, "support@example.com", raw); errors.Is(err, ErrCleanerBusy) {
			waiting++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if waiting == 0 {
		t.Fatal("the forged senders never filled their part")
	}
	verified := append([]byte("Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example header.s=s1; spf=pass smtp.mailfrom=customer.example; dmarc=pass header.from=customer.example\r\n"),
		withFile("v1", "Hello", "run.bat", "echo")...)
	if _, err := f.relay.Handle(t.Context(), envFrom, "support@example.com", verified); err != nil {
		t.Fatalf("a verified customer's mail waits: %v", err)
	}
	// The same mail without the edge's word for it is one more forged one.
	if _, err := f.relay.Handle(t.Context(), envFrom, "support@example.com", withFile("u1", "Hello", "run.bat", "echo")); !errors.Is(err, ErrCleanerBusy) {
		t.Fatalf("an unverified mail used the verified part: %v", err)
	}
}

// F12: only a pass whose DKIM signature is aligned with From counts.
func TestR3VerifiedSender(t *testing.T) {
	for ar, want := range map[string]bool{
		"mx.cloudflare.net; dkim=pass header.d=customer.example; dmarc=pass header.from=customer.example":           true,
		"mx.cloudflare.net; dkim=pass header.i=@mail.customer.example; dmarc=pass header.from=customer.example":     true,
		"mx.cloudflare.net; dkim=pass header.d=other.example; spf=pass; dmarc=pass header.from=customer.example":    false,
		"mx.cloudflare.net; dkim=fail header.d=customer.example; spf=pass; dmarc=pass header.from=customer.example": false,
		"mx.cloudflare.net; dkim=pass header.d=customer.example; dmarc=fail header.from=customer.example":           false,
		"other.example; dkim=pass header.d=customer.example; dmarc=pass header.from=customer.example":               false,
	} {
		raw := append([]byte("Authentication-Results: "+ar+"\r\n"), crlf(customerMail)...)
		if got := verifiedSender(header(t, raw)); got != want {
			t.Errorf("%s: %v", ar, got)
		}
	}
}
