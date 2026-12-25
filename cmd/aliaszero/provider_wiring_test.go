package main

import (
	"io"
	"log/slog"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/config"
)

// Amazon SES and Resend carried real mail on 2.2.1, so the relay they get
// is the same: no headers added, the same TLS ports, SES's account faults.
func TestTheRelayForSESAndResendIsAsIn221(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, host := range []string{"email-smtp.us-east-2.amazonaws.com", "smtp.resend.com", "smtp.example.net"} {
		r := smtpRelay(config.Config{SMTPHost: host, SMTPPort: "465"}, log)
		if r.Headers != nil {
			t.Errorf("%s gets headers", host)
		}
		for port, want := range map[string]bool{"465": true, "2465": true, "587": false, "2525": false} {
			if got := r.TLSFromStart(port); got != want {
				t.Errorf("%s %s: TLS from start %v", host, port, got)
			}
		}
		if (r.AccountFault != nil) != (host == "email-smtp.us-east-2.amazonaws.com") {
			t.Errorf("%s: account faults changed", host)
		}
	}
	r := smtpRelay(config.Config{SMTPHost: "smtp.postmarkapp.com", SMTPPort: "587"}, log)
	if r.Headers == nil || r.Headers("<a@b.example>") == "" {
		t.Error("Postmark gets no X-PM-KeepID")
	}
}
