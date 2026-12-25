package provider

import (
	"encoding/json"
	"net/textproto"
	"strings"
	"testing"
)

func TestHostsMatchOnlyTheServicesOwnNames(t *testing.T) {
	for host, want := range map[string]string{
		"smtp.resend.com":                       "Resend",
		"SMTP.Resend.com.":                      "Resend",
		"smtp.sendgrid.net":                     "SendGrid",
		"in-v3.mailjet.com":                     "Mailjet",
		"email-smtp.us-east-2.amazonaws.com":    "Amazon SES",
		"smtp.postmarkapp.com":                  "Postmark",
		"smtp-broadcasts.postmarkapp.com":       "Postmark",
		"smtp.mailgun.org":                      "Mailgun",
		"smtp.eu.mailgun.org":                   "Mailgun",
		"smtp-relay.brevo.com":                  "Brevo",
		"smtp-relay.sendinblue.com":             "Brevo",
		"smtp.zeptomail.com":                    "Zoho ZeptoMail",
		"live.smtp.mailtrap.io":                 "Mailtrap",
		"live.smtp.eu.mailtrap.io":              "Mailtrap",
		"mail.smtp2go.com":                      "SMTP2GO",
		"smtp.resend.com.evil.example":          "",
		"evilresend.com":                        "",
		"sandbox.smtp.mailtrap.io":              "",
		"smtp.example.net":                      "",
		"email-smtp.us-east-2.amazonaws.com.cn": "",
	} {
		p, ok := For(host)
		if p.Name != want || ok != (want != "") {
			t.Errorf("%s: got %q %v, want %q", host, p.Name, ok, want)
		}
	}
}

// 465 and 2465 start with TLS for every host, as in 2.2.1. The table can
// only add ports.
func TestImplicitTLSPorts(t *testing.T) {
	for _, host := range []string{"smtp.example.net", "smtp.postmarkapp.com", "smtp.resend.com"} {
		p, _ := For(host)
		for port, want := range map[string]bool{"465": true, "2465": true, "587": false, "2525": false, "25": false} {
			if got := p.ImplicitTLS(port); got != want {
				t.Errorf("%s %s: got %v", host, port, got)
			}
		}
	}
	p, _ := For("mail.smtp2go.com")
	for _, port := range []string{"465", "8465", "443"} {
		if !p.ImplicitTLS(port) {
			t.Errorf("smtp2go %s should start with TLS", port)
		}
	}
	if p.ImplicitTLS("8025") {
		t.Error("smtp2go 8025 is STARTTLS")
	}
}

// Amazon SES and Resend have carried real mail through AliasZero. They get
// no header added, so nothing on the wire changes for them.
func TestServicesThatCarriedRealMailGetNoHeaders(t *testing.T) {
	for _, host := range []string{"email-smtp.us-east-2.amazonaws.com", "smtp.resend.com", "smtp.example.net"} {
		p, _ := For(host)
		if p.KeepID != "" || p.Tag != nil || p.Headers("<a@b.example>") != "" {
			t.Errorf("%s gets headers", host)
		}
	}
	p, _ := For("email-smtp.us-east-2.amazonaws.com")
	if !p.ServiceBounces || p.AccountFault == nil {
		t.Error("SES lost its bounce address or account faults")
	}
	r, _ := For("smtp.resend.com")
	if r.ServiceBounces || r.AccountFault != nil {
		t.Error("Resend's handling changed")
	}
}

func TestPostmarkKeepsTheIDAndTagsIt(t *testing.T) {
	p, _ := For("smtp.postmarkapp.com")
	got := p.Headers("<0f1e2d@example.com>")
	want := "X-PM-KeepID: true\r\nX-PM-Metadata-aliaszero-msgid: 0f1e2d@example.com\r\n"
	if got != want {
		t.Fatalf("got %q", got)
	}
}

func TestSendGridTagIsValidJSON(t *testing.T) {
	p, _ := For("smtp.sendgrid.net")
	h := p.Headers("<0f1e2d@example.com>")
	name, v, ok := strings.Cut(strings.TrimSuffix(h, "\r\n"), ": ")
	if !ok || name != "X-SMTPAPI" {
		t.Fatalf("got %q", h)
	}
	var x struct {
		UniqueArgs map[string]string `json:"unique_args"`
	}
	if err := json.Unmarshal([]byte(v), &x); err != nil || x.UniqueArgs["aliaszero_msgid"] != "0f1e2d@example.com" {
		t.Fatalf("got %q %v", v, err)
	}
}

// A Message-ID that is not a plain <left@right> gets no tag, so nothing a
// sender wrote can start a header line or break the JSON.
func TestOddMessageIDsGetNoTag(t *testing.T) {
	p, _ := For("smtp.sendgrid.net")
	pm, _ := For("smtp.postmarkapp.com")
	for _, id := range []string{"", "abc@example.com", "<>", "<a b@example.com>", "<a@b@example.com>",
		"<a\r\nX-Evil: 1@example.com>", "<a\"}@example.com>", "<noat>", "<" + strings.Repeat("a", 260) + "@x.example>", "<é@x.example>"} {
		if h := p.Headers(id); h != "" {
			t.Errorf("%q: sendgrid got %q", id, h)
		}
		if h := pm.Headers(id); h != "X-PM-KeepID: true\r\n" {
			t.Errorf("%q: postmark got %q", id, h)
		}
	}
}

func TestAccountFaults(t *testing.T) {
	cases := []struct {
		host, msg string
		want      bool
	}{
		{"email-smtp.us-east-2.amazonaws.com", "Message rejected: Email address is not verified. The following identities failed the check", true},
		{"email-smtp.us-east-2.amazonaws.com", "Message rejected: attachment type not allowed", false},
		{"smtp.sendgrid.net", "The from address does not match a verified Sender Identity", true},
		{"smtp.sendgrid.net", "You are temporarily blocked from sending emails due to repeated bad requests.", true},
		{"smtp.sendgrid.net", "5.1.1 mailbox unavailable", false},
		{"mail.smtp2go.com", "Your monthly email allowance is exhausted", true},
		{"mail.smtp2go.com", "Your username has exceeded the allowed sending rate", true},
		{"mail.smtp2go.com", "From header sender domain not verified", true},
		{"mail.smtp2go.com", "Asked Not to Receive Your Email", false},
		{"smtp.mailgun.org", "Free accounts are for test purposes only. Please upgrade or add the address to authorized recipients", true},
		{"smtp.mailgun.org", "5.7.1 Relaying denied", true},
		{"smtp-relay.brevo.com", "Your sending platform is currently disabled", true},
		{"smtp.zeptomail.com", "Relaying disallowed as support@example.com", true},
		{"live.smtp.mailtrap.io", "5.7.1 Sending from domain example.com is not allowed", true},
		{"live.smtp.mailtrap.io", "5.1.1 Recipient in suppression list", false},
	}
	for _, c := range cases {
		p, _ := For(c.host)
		got := p.AccountFault != nil && p.AccountFault(&textproto.Error{Code: 550, Msg: c.msg})
		if got != c.want {
			t.Errorf("%s %q: got %v", c.host, c.msg, got)
		}
	}
	if p, _ := For("smtp.postmarkapp.com"); p.AccountFault != nil {
		t.Error("Postmark accepts first and refuses nothing over SMTP, so it needs no account faults")
	}
}
