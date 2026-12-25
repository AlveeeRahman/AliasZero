// Package provider knows the SMTP relay services AliasZero has been set up
// with: how to recognise each one by its SMTP host, where it keeps a
// domain's DKIM key and SPF record, which ports start TLS at once, which
// headers it reads on a message, and which of its refusals are about the
// account rather than the message.
//
// Every fact comes from the service's own documentation, named next to it.
// A service this table does not know is sent to as plain SMTP over TLS, as
// before. Only Amazon SES and Resend have carried real mail through
// AliasZero. The others follow their documentation and are tested against
// fake servers.
package provider

import (
	"encoding/json"
	"net/textproto"
	"slices"
	"strings"
)

// Provider is one SMTP relay service.
type Provider struct {
	// Name is how the doctor and the log name the service.
	Name string
	// DKIM are the DKIM record names under the domain, any one is enough,
	// none if the service picks them at random.
	DKIM []string
	// SPF is where the service's SPF record lives ("" = the domain itself).
	SPF string
	// Include is the include: the SPF record must carry, any one is enough,
	// none if the service names none or the name is random.
	Include []string
	// Notes are what the user has to check in the service's dashboard
	// instead of a DKIM name this check can't look up. %s is the domain.
	Notes []string
	// TLSPorts are the ports on which TLS starts with the connection. On
	// every other port AliasZero requires STARTTLS.
	TLSPorts []string
	// ServiceBounces says the service mails delivery reports to the envelope
	// sender it was given and replaces the Message-ID, so AliasZero sends with
	// a bounce address to match them by (internal/relay Config.ServiceBounces).
	ServiceBounces bool
	// KeepID is a header the service reads to keep the Message-ID AliasZero
	// set, written before the message as it stands.
	KeepID string
	// Tag builds the header that carries AliasZero's own id for a message in
	// a field the service echoes back in its delivery events. id is the
	// message's Message-ID without angle brackets. "" adds nothing.
	Tag func(id string) string
	// Events is the ALIASZERO_EVENTS_SERVICE name of the service's delivery
	// events. Tag is only for them, so it is used only when that setting
	// names this service (WithEvents).
	Events string
	// AccountFault reports whether a 5xx answer to a recipient or to the
	// message is about the account or the sending domain, not the message.
	AccountFault func(*textproto.Error) bool
}

// Generic is used for a host this package doesn't know.
var Generic = Provider{}

// For returns the provider of an SMTP host, and whether it is known.
func For(smtpHost string) (Provider, bool) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(smtpHost), "."))
	for _, e := range table {
		if e.match(h) {
			return e.p, true
		}
	}
	return Generic, false
}

// ImplicitTLS reports whether TLS starts with the connection on port for
// this provider. 465 (RFC 8314 section 3.3) and 2465, the second such port of
// Amazon SES and Resend, always do, as in 2.2.1.
func (p Provider) ImplicitTLS(port string) bool {
	return port == "465" || port == "2465" || slices.Contains(p.TLSPorts, port)
}

// WithEvents is p with its Tag kept only when the delivery events service
// in use (ALIASZERO_EVENTS_SERVICE, "" for none) is this service's, so a
// settings file from before the events setting sends no new tag header.
func (p Provider) WithEvents(service string) Provider {
	if p.Events == "" || !strings.EqualFold(p.Events, service) {
		p.Tag = nil
	}
	return p
}

// Headers returns the header lines, each ending in CRLF, to add before a
// message with this Message-ID header value. id is checked first, because
// it goes into a header of its own: a Message-ID that is not a plain
// <left@right> of visible ASCII gets no tag (RFC 5322 section 3.6.4).
func (p Provider) Headers(messageID string) string {
	var b strings.Builder
	if p.KeepID != "" {
		b.WriteString(p.KeepID + "\r\n")
	}
	if p.Tag != nil {
		if id, ok := plainID(messageID); ok {
			if h := p.Tag(id); h != "" {
				b.WriteString(h + "\r\n")
			}
		}
	}
	return b.String()
}

// plainID returns the inside of <id>, when it is 1 to 250 characters of
// visible ASCII with one @ and none of the characters that would end a
// header, a JSON string or a msg-id.
func plainID(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) < 3 || v[0] != '<' || v[len(v)-1] != '>' {
		return "", false
	}
	id := v[1 : len(v)-1]
	if len(id) == 0 || len(id) > 250 || strings.Count(id, "@") != 1 {
		return "", false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`<>"\(),;:[]`, c) >= 0 {
			return "", false
		}
	}
	return id, true
}

// containsAny reports whether the lowered text of te has one of the phrases.
func containsAny(te *textproto.Error, phrases ...string) bool {
	msg := strings.ToLower(te.Msg)
	for _, p := range phrases {
		if strings.Contains(msg, p) {
			return true
		}
	}
	return false
}

type entry struct {
	match func(host string) bool
	p     Provider
}

func suffix(domain string) func(string) bool {
	return func(h string) bool { return h == domain || strings.HasSuffix(h, "."+domain) }
}

// SESHost reports whether host is an Amazon SES SMTP endpoint: the public
// ones, email-smtp.REGION.amazonaws.com, their email-smtp-fips and api.aws
// forms (docs.aws.amazon.com/general/latest/gr/ses.html), and a VPC endpoint,
// which puts a label of its own in front. SES Mail Manager endpoints have
// other names and are not counted.
func SESHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !strings.HasSuffix(h, ".amazonaws.com") && !strings.HasSuffix(h, ".api.aws") {
		return false
	}
	labels := strings.Split(h, ".")
	return slices.Contains(labels, "email-smtp") || slices.Contains(labels, "email-smtp-fips")
}

// SESAccountFault reports whether an Amazon SES refusal is about the account
// or the sending domain: sending paused, an identity that is not verified,
// which in the sandbox can be the recipient, a broken MAIL FROM domain or
// configuration set, or an IAM policy that does not allow it. The texts are
// from docs.aws.amazon.com/ses/latest/dg, troubleshoot-smtp.html and
// troubleshoot-error-messages.html, and the two "sending" ones are what users
// report. SES gives them as a 554 to the message, although no mail would get
// through.
func SESAccountFault(te *textproto.Error) bool {
	msg := strings.TrimPrefix(strings.ToLower(te.Msg), "message rejected: ")
	for _, s := range []string{"access denied", "email address is not verified", "account is paused",
		"sending paused", "sending suspended", "mail from domain is not verified"} {
		if strings.HasPrefix(msg, s) {
			return true
		}
	}
	// SES puts the name of the set in the middle.
	return strings.HasPrefix(msg, "configuration set ") && strings.Contains(msg, "does not exist")
}

// table is checked in order. Each host rule matches the service's own SMTP
// host names only, so a look-alike domain gets the generic entry.
var table = []entry{
	{suffix("resend.com"), Provider{
		// resend.com/docs/knowledge-base/cloudflare: TXT resend._domainkey,
		// MX and TXT "v=spf1 include:amazonses.com ~all" on send. Domains on
		// Resend Forge point send at send.forge.rmta.net with a CNAME, which
		// answers with "v=spf1 include:_spf.forge.rmta.net ~all".
		// resend.com/docs/send-with-smtp: TLS from the start on 465 and 2465.
		Name: "Resend", DKIM: []string{"resend._domainkey"}, SPF: "send",
		Include:  []string{"include:_spf.forge.rmta.net", "include:amazonses.com"},
		TLSPorts: []string{"465", "2465"},
	}},
	{suffix("sendgrid.net"), Provider{
		// SendGrid domain authentication: CNAME s1._domainkey (automated
		// security) or TXT m1._domainkey. The SPF host em#### is random.
		// twilio.com/docs/sendgrid/for-developers/sending-email/
		// integrating-with-the-smtp-api: 465 is SSL, 25, 587 and 2525 STARTTLS.
		Name: "SendGrid", DKIM: []string{"s1._domainkey", "m1._domainkey"},
		TLSPorts: []string{"465"},
		// twilio.com/docs/sendgrid/for-developers/sending-email/
		// building-an-x-smtpapi-header: unique_args come back in Event
		// Webhook events, one X-SMTPAPI header per message, under 1,000
		// characters. The value is not personal data.
		Events: "sendgrid",
		Tag: func(id string) string {
			b, err := json.Marshal(map[string]map[string]string{"unique_args": {"aliaszero_msgid": id}})
			if err != nil {
				return ""
			}
			return "X-SMTPAPI: " + string(b)
		},
		// twilio.com/docs/sendgrid/for-developers/sending-email/
		// smtp-errors-and-troubleshooting.
		AccountFault: func(te *textproto.Error) bool {
			return containsAny(te, "does not match a verified sender identity", "not authorized to send from",
				"unauthenticated senders not allowed", "temporarily blocked from sending")
		},
	}},
	{suffix("mailjet.com"), Provider{
		// dev.mailjet.com: TXT mailjet._domainkey, SPF include:spf.mailjet.com.
		Name: "Mailjet", DKIM: []string{"mailjet._domainkey"}, Include: []string{"include:spf.mailjet.com"},
		TLSPorts: []string{"465"},
	}},
	{SESHost, Provider{
		// Easy DKIM: three CNAMEs at TOKEN._domainkey with random tokens. SPF
		// goes on a MAIL FROM subdomain the user names, and is optional.
		// docs.aws.amazon.com/ses/latest/dg/smtp-connect.html: TLS Wrapper on
		// 465 and 2465.
		Name: "Amazon SES", TLSPorts: []string{"465", "2465"}, ServiceBounces: true, AccountFault: SESAccountFault,
		Notes: []string{
			"Amazon SES picks random names for the DKIM records of %s, so this check can't look them up. Open the domain in the SES console, in the Region of your SMTP host, and check that it and its DKIM show as verified",
			"with Amazon SES, SPF for %s goes on the custom MAIL FROM subdomain if you set one up. Without one, DMARC passes on DKIM alone",
			"Amazon SES mails the bounce of a reply back to a reply address on %s, and AliasZero passes it on to you. Keep Email Feedback Forwarding on for the domain in the SES console",
			"Amazon SES can keep a suppression list for your account. It accepts mail to an address on the list but doesn't deliver it. Check in the SES console that your own mailbox is not on the list, or no mail to %s reaches you. The page Sending mail in the docs shows how SES can tell you directly",
		},
	}},
	{suffix("postmarkapp.com"), Provider{
		// postmarkapp.com/developer/user-guide/send-email-with-smtp: ports 25,
		// 2525 and 587, TLS through STARTTLS only. "By default, Postmark will
		// replace all Message-ID headers for outbound SMTP messages", unless
		// the message has X-PM-KeepID: true. X-PM-Metadata-* headers become
		// metadata, which Postmark's bounce webhooks carry.
		// postmarkapp.com/support/article/how-do-i-verify-a-domain: the DKIM
		// TXT name is shown in the dashboard, and SPF aligns through a custom
		// Return-Path CNAME (pm-bounces to pm.mtasv.net), so no include.
		// postmarkapp.com/support/article/1125-custom-metadata-faq: a
		// metadata value is at most 80 characters, so a longer id gets no tag.
		Name: "Postmark", KeepID: "X-PM-KeepID: true", Events: "postmark",
		Tag: func(id string) string {
			if len(id) > 80 {
				return ""
			}
			return "X-PM-Metadata-aliaszero-msgid: " + id
		},
		Notes: []string{
			"Postmark shows the DKIM record for %s in its dashboard under Sender Signatures or Domains. Check there that DKIM and the Return-Path show as verified",
			"Postmark accepts every SMTP message first and checks it afterwards, so a refused mail to %s shows up only in its activity log or its bounce webhook. The section Delivery events of the page Sending mail in the docs shows how to send those events to AliasZero",
		},
	}},
	{suffix("mailgun.org"), Provider{
		// documentation.mailgun.com/docs/mailgun/user-manual/sending-messages/
		// send-smtp: smtp.mailgun.org (EU smtp.eu.mailgun.org), 465 TLS from
		// the start, 25, 587 and 2525 STARTTLS. domains-verify: SPF
		// "v=spf1 include:mailgun.org ~all", DKIM TXT with a selector shown in
		// the control panel.
		Name: "Mailgun", Include: []string{"include:mailgun.org"}, TLSPorts: []string{"465"},
		Notes: []string{
			"Mailgun picks the DKIM selector for %s and shows it in its control panel under Domains. Check there that the domain shows as verified",
		},
		AccountFault: func(te *textproto.Error) bool {
			return containsAny(te, "free accounts are for test purposes only", "relaying denied", "domain is disabled", "domain disabled")
		},
	}},
	{func(h string) bool { return suffix("brevo.com")(h) || suffix("sendinblue.com")(h) }, Provider{
		// developers.brevo.com/docs/smtp-integration: smtp-relay.brevo.com,
		// 465 SSL/TLS, 587 and 2525. help.brevo.com/hc/en-us/articles/
		// 12163873383186: the DKIM and Brevo code records come from the
		// account. help.brevo.com/hc/en-us/articles/115000188150: errors.
		Name: "Brevo", TLSPorts: []string{"465"},
		Notes: []string{
			"Brevo shows the DKIM and Brevo code records for %s in its dashboard under Senders, Domains and Dedicated IPs. Check there that the domain shows as authenticated",
		},
		AccountFault: func(te *textproto.Error) bool {
			return containsAny(te, "sending platform is currently disabled", "smtp account is not yet activated", "unauthorized ip address")
		},
	}},
	{suffix("zeptomail.com"), Provider{
		// help.zoho.com ... how-to-configure-smtp: smtp.zeptomail.com, 465
		// SSL, 587 TLS. zoho.com/zeptomail/help/api/smtp-error-codes.html:
		// "553 Relaying disallowed" for a From domain not set up.
		Name: "Zoho ZeptoMail", TLSPorts: []string{"465"},
		Notes: []string{
			"ZeptoMail shows the DKIM and bounce records for %s in its dashboard under Domains. Check there that both show as verified",
		},
		AccountFault: func(te *textproto.Error) bool { return containsAny(te, "relaying disallowed") },
	}},
	{func(h string) bool { return h == "live.smtp.mailtrap.io" || h == "live.smtp.eu.mailtrap.io" }, Provider{
		// docs.mailtrap.io/email-api-smtp/setup/smtp-integration: the sending
		// hosts. sandbox.smtp.mailtrap.io is Mailtrap's test inbox and gets
		// the generic entry. setup/sending-domain: DKIM CNAMEs rwmt1 and
		// rwmt2. help/troubleshooting/sending-from-domain-not-allowed.
		Name: "Mailtrap", DKIM: []string{"rwmt1._domainkey", "rwmt2._domainkey"},
		AccountFault: func(te *textproto.Error) bool {
			return containsAny(te, "is not allowed") && containsAny(te, "sending from domain")
		},
	}},
	{suffix("smtp2go.com"), Provider{
		// support.smtp2go.com/hc/en-gb/articles/223087627-SMTP-Settings:
		// mail.smtp2go.com, SSL on 465, 8465 and 443, STARTTLS on 25, 2525,
		// 8025, 587 and 80. ...13990494697369-Common-Sending-Errors: texts
		// for an unverified domain, a blocked user or IP, a used-up monthly
		// allowance and a sending rate, all given as 5xx.
		Name: "SMTP2GO", TLSPorts: []string{"465", "8465", "443"},
		Notes: []string{
			"SMTP2GO shows the records for %s under Sending, Verified Senders. Check there that the domain shows as verified",
		},
		AccountFault: func(te *textproto.Error) bool {
			return containsAny(te, "sender domain not verified", "smtp username is not allowed to send", "ip address is not allowed to send",
				"monthly email allowance is exhausted", "exceeded the allowed sending rate", "smtp sender is not on your allowed list")
		},
	}},
}
