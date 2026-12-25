package main

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/config"
)

// A 2.2.1 settings file that points at Postmark or SendGrid gets no tag
// header until ALIASZERO_EVENTS_SERVICE names that service. Postmark's
// X-PM-KeepID is on either way.
func TestTagHeadersNeedTheEventsSetting(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	id := "<0123456789abcdef0123456789abcdef@example.com>"
	headers := func(host, events string) string {
		r := smtpRelay(config.Config{SMTPHost: host, SMTPPort: "587", EventsService: events}, log)
		if r.Headers == nil {
			return ""
		}
		return r.Headers(id)
	}
	if h := headers("smtp.postmarkapp.com", ""); h != "X-PM-KeepID: true\r\n" {
		t.Errorf("Postmark without events: %q", h)
	}
	if h := headers("smtp.postmarkapp.com", "postmark"); !strings.Contains(h, "X-PM-Metadata-aliaszero-msgid: ") {
		t.Errorf("Postmark with its events: %q", h)
	}
	if h := headers("smtp.sendgrid.net", ""); h != "" {
		t.Errorf("SendGrid without events: %q", h)
	}
	if h := headers("smtp.sendgrid.net", "mailgun"); h != "" {
		t.Errorf("SendGrid with another service's events: %q", h)
	}
	if h := headers("smtp.sendgrid.net", "sendgrid"); !strings.HasPrefix(h, "X-SMTPAPI: ") {
		t.Errorf("SendGrid with its events: %q", h)
	}
	for _, host := range []string{"email-smtp.us-east-2.amazonaws.com", "smtp.resend.com"} {
		for _, ev := range []string{"", "resend", "postmark", "sendgrid"} {
			if h := headers(host, ev); h != "" {
				t.Errorf("%s with %q gets %q", host, ev, h)
			}
		}
	}
}
