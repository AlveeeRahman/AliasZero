package mailhost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Resolver is the part of net.Resolver the DNS check uses.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// Check is the result for one record the customer has to publish.
type Check struct {
	Label    string // what the record is for, in plain words
	Name     string // where it goes
	Type     string
	Want     string
	Found    []string
	OK       bool
	Required bool   // mail won't work, or the domain isn't proven, without it
	Warn     string // set when the record passes but leaves something open
}

// VerifyName is where the ownership record goes.
func VerifyName(domain string) string { return "_aliaszero-verify." + domain }

// VerifyValue is the text of the ownership record.
func VerifyValue(token string) string { return "aliaszero-verify=" + token }

// CheckOwnership looks for the ownership TXT record.
func CheckOwnership(ctx context.Context, r Resolver, domain, token string) Check {
	c := Check{Label: "Proves you own the domain", Name: VerifyName(domain), Type: "TXT", Want: VerifyValue(token), Required: true}
	txts, _ := r.LookupTXT(ctx, c.Name)
	c.Found = txts
	for _, t := range txts {
		if strings.TrimSpace(t) == c.Want {
			c.OK = true
		}
	}
	return c
}

// CheckZone compares the records the mail server asks for with what DNS
// serves. MX, SPF, every DKIM key and DMARC are required. The rest (service
// records, MTA-STS, TLS reports, client set-up names) are listed so the
// customer can add them, but mail works without them.
func CheckZone(ctx context.Context, r Resolver, domain string, zone []Record) []Check {
	domain = strings.ToLower(domain)
	var out []Check
	for _, rec := range zone {
		if rec.Name != domain && !strings.HasSuffix(rec.Name, "."+domain) {
			continue // never check names outside the customer's domain
		}
		switch {
		case rec.Type == "MX" && rec.Name == domain:
			out = append(out, checkMX(ctx, r, rec))
		case rec.Type == "TXT" && rec.Name == domain && strings.HasPrefix(rec.Value, "v=spf1"):
			out = append(out, checkSPF(ctx, r, rec))
		case rec.Type == "TXT" && strings.Contains(rec.Name, "._domainkey."):
			want := dkimKey(rec.Value)
			out = append(out, checkTXT(ctx, r, rec, "Signs outgoing mail (DKIM)", func(t string) bool {
				return want != "" && dkimKey(t) == want
			}))
		case rec.Type == "TXT" && rec.Name == "_dmarc."+domain:
			out = append(out, checkDMARC(ctx, r, rec))
		default:
			out = append(out, Check{Label: "Optional: helps mail apps and secure delivery", Name: rec.Name, Type: rec.Type, Want: rec.Value})
		}
	}
	return out
}

// Ready reports whether every required check passed.
func Ready(checks []Check) bool {
	seen := false
	for _, c := range checks {
		if c.Required {
			seen = true
			if !c.OK {
				return false
			}
		}
	}
	return seen
}

// checkMX passes when the mail server's host has the lowest preference of
// every MX record, on its own. Senders try the lowest preference first
// (RFC 5321 section 5.1), so a host that ties or comes first would take
// some or all of the domain's mail. A backup host with a higher preference
// passes with a warning, because mail that reaches it bypasses the checks
// on the mail server unless it hands everything on.
func checkMX(ctx context.Context, r Resolver, rec Record) Check {
	c := Check{Label: "Sends the domain's mail to the mail server", Name: rec.Name, Type: "MX", Want: rec.Value, Required: true}
	f := strings.Fields(rec.Value)
	host := trimDot(strings.ToLower(f[len(f)-1]))
	mxs, err := r.LookupMX(ctx, rec.Name)
	if err != nil && !isNotFound(err) {
		c.Found = []string{"lookup failed"}
		return c
	}
	ours, found := uint16(0), false
	for _, mx := range mxs {
		h := trimDot(strings.ToLower(mx.Host))
		c.Found = append(c.Found, fmt.Sprintf("%d %s", mx.Pref, h))
		if h == host && (!found || mx.Pref < ours) {
			ours, found = mx.Pref, true
		}
	}
	if !found {
		return c
	}
	backup := false
	for _, mx := range mxs {
		if trimDot(strings.ToLower(mx.Host)) == host {
			continue
		}
		if mx.Pref <= ours {
			c.Warn = "Another MX record has the same or a lower number, so some mail goes there first. Remove it or give it a higher number."
			return c
		}
		backup = true
	}
	c.OK = true
	if backup {
		c.Warn = "A backup MX record is set. Mail that reaches it skips this server's checks, so make sure it passes everything on."
	}
	return c
}

func checkTXT(ctx context.Context, r Resolver, rec Record, label string, match func(string) bool) Check {
	c := Check{Label: label, Name: rec.Name, Type: "TXT", Want: rec.Value, Required: true}
	txts, err := r.LookupTXT(ctx, rec.Name)
	if err != nil && !isNotFound(err) {
		c.Found = []string{"lookup failed"}
		return c
	}
	c.Found = txts
	for _, t := range txts {
		if match(t) {
			c.OK = true
		}
	}
	return c
}

// checkSPF passes when the domain has exactly one SPF record (RFC 7208
// section 4.5 makes two a permanent error), it allows every sender the mail
// server's record allows, and it ends in -all or ~all so that other senders
// fail. Extra mechanisms, such as a separate sending service, are fine.
func checkSPF(ctx context.Context, r Resolver, rec Record) Check {
	c := Check{Label: "Lets the mail server send for the domain (SPF)", Name: rec.Name, Type: "TXT", Want: rec.Value, Required: true}
	txts, err := r.LookupTXT(ctx, rec.Name)
	if err != nil && !isNotFound(err) {
		c.Found = []string{"lookup failed"}
		return c
	}
	var spf []string
	for _, t := range txts {
		if f := strings.Fields(strings.ToLower(t)); len(f) > 0 && f[0] == "v=spf1" {
			spf = append(spf, t)
		}
	}
	c.Found = spf
	if len(spf) != 1 {
		return c
	}
	have := map[string]bool{}
	ends := false
	for _, term := range strings.Fields(strings.ToLower(spf[0]))[1:] {
		have[strings.TrimPrefix(term, "+")] = true
		if term == "-all" || term == "~all" {
			ends = true
		}
	}
	for _, term := range strings.Fields(strings.ToLower(rec.Value))[1:] {
		term = strings.TrimPrefix(term, "+")
		if strings.HasSuffix(term, "all") {
			continue
		}
		if !have[term] {
			return c
		}
	}
	c.OK = ends
	return c
}

// checkDMARC passes when the domain has exactly one DMARC record (RFC 7489
// section 6.6.3 ignores the policy when there are more) with a p= policy.
// The tag is read wherever it sits in the record. reject and quarantine pass
// cleanly. p=none passes with a warning: it meets the large mailbox
// providers' sender rules, but it only reports, so mail forged with the
// customer's domain is still delivered. pct below 100 also warns.
func checkDMARC(ctx context.Context, r Resolver, rec Record) Check {
	c := Check{Label: "Tells receivers what to do with mail that fails (DMARC)", Name: rec.Name, Type: "TXT", Want: rec.Value, Required: true}
	txts, err := r.LookupTXT(ctx, rec.Name)
	if err != nil && !isNotFound(err) {
		c.Found = []string{"lookup failed"}
		return c
	}
	var dmarc []string
	for _, t := range txts {
		if k, v, ok := strings.Cut(strings.Split(t, ";")[0], "="); ok && strings.EqualFold(strings.TrimSpace(k), "v") && strings.TrimSpace(v) == "DMARC1" {
			dmarc = append(dmarc, t)
		}
	}
	c.Found = dmarc
	if len(dmarc) != 1 {
		return c
	}
	tags := map[string]string{}
	for _, part := range strings.Split(dmarc[0], ";")[1:] {
		if k, v, ok := strings.Cut(part, "="); ok {
			k = strings.ToLower(strings.TrimSpace(k))
			if _, dup := tags[k]; !dup {
				tags[k] = strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	switch tags["p"] {
	case "reject", "quarantine":
		c.OK = true
	case "none":
		c.OK = true
		c.Warn = "The policy is p=none, which only reports. Mail forged with your domain still reaches inboxes until you change it to quarantine or reject."
		return c
	default:
		return c
	}
	if pct, ok := tags["pct"]; ok && pct != "100" {
		c.Warn = "The pct tag applies the policy to only part of the failing mail. Remove it, or set it to 100, so the policy covers all of it."
	}
	return c
}

// dkimKey returns the p= value of a DKIM record, without spaces.
func dkimKey(txt string) string {
	for _, part := range strings.Split(txt, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.TrimSpace(k) == "p" {
			return strings.Join(strings.Fields(v), "")
		}
	}
	return ""
}

func isNotFound(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && d.IsNotFound
}
