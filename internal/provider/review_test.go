package provider

import (
	"strings"
	"testing"
)

// Postmark keeps metadata values to 80 characters, so a longer id gets no
// tag, and X-PM-KeepID stays.
func TestPostmarkTagsOnlyAnIDThatFitsItsMetadata(t *testing.T) {
	p, ok := For("smtp.postmarkapp.com")
	if !ok {
		t.Fatal("Postmark not known")
	}
	short := strings.Repeat("a", 66) + "@example.com" // 78
	long := strings.Repeat("a", 70) + "@example.com"  // 82
	if h := p.Headers("<" + short + ">"); !strings.Contains(h, "X-PM-Metadata-aliaszero-msgid: "+short+"\r\n") || !strings.HasPrefix(h, "X-PM-KeepID: true\r\n") {
		t.Fatalf("short id: %q", h)
	}
	if h := p.Headers("<" + long + ">"); h != "X-PM-KeepID: true\r\n" {
		t.Fatalf("long id: %q", h)
	}
}

// The tag header is for the service's own delivery events, so it is kept
// only when ALIASZERO_EVENTS_SERVICE names that service.
func TestTheTagFollowsTheEventsSetting(t *testing.T) {
	id := "<0123456789abcdef0123456789abcdef@example.com>"
	for _, c := range []struct {
		host, events, want, not string
	}{
		{"smtp.postmarkapp.com", "", "X-PM-KeepID: true", "X-PM-Metadata"},
		{"smtp.postmarkapp.com", "sendgrid", "X-PM-KeepID: true", "X-PM-Metadata"},
		{"smtp.postmarkapp.com", "postmark", "X-PM-Metadata-aliaszero-msgid", ""},
		{"smtp.sendgrid.net", "", "", "X-SMTPAPI"},
		{"smtp.sendgrid.net", "resend", "", "X-SMTPAPI"},
		{"smtp.sendgrid.net", "sendgrid", "X-SMTPAPI", ""},
	} {
		p, _ := For(c.host)
		h := p.WithEvents(c.events).Headers(id)
		if c.want != "" && !strings.Contains(h, c.want) || c.not != "" && strings.Contains(h, c.not) || c.want == "" && h != "" {
			t.Errorf("%s with events %q: %q", c.host, c.events, h)
		}
	}
}
