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

// lookupFailed stands in Check.Found when the DNS lookup itself failed, as
// opposed to finding no record. Such a check proves nothing either way.
const lookupFailed = "lookup failed"

// VerifyName is where the ownership record goes.
func VerifyName(domain string) string { return "_aliaszero-verify." + domain }

// VerifyValue is the text of the ownership record.
func VerifyValue(token string) string { return "aliaszero-verify=" + token }

// CheckOwnership looks for the ownership TXT record.
func CheckOwnership(ctx context.Context, r Resolver, domain, token string) Check {
	c := Check{Label: "Proves you own the domain", Name: VerifyName(domain), Type: "TXT", Want: VerifyValue(token), Required: true}
	txts, err := r.LookupTXT(ctx, c.Name)
	if err != nil && !isNotFound(err) {
		c.Found = []string{lookupFailed}
		return c
	}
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
		c.Found = []string{lookupFailed}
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
		c.Found = []string{lookupFailed}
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
// server's record allows, and its first "all" is -all or ~all so that other
// senders fail. Extra mechanisms, such as a separate sending service, are
// fine. Receivers try the terms left to right and stop at the first match
// (section 4.6.2), so a record is refused when anything before that all lets
// every address pass: +all, a bare all or ?all, or an ip4 or ip6 range with
// prefix 0. Mechanisms after the first all are never tested (section 5.1),
// so a record with any is refused too: what the customer meant by them never
// takes effect. Then the record is walked through its includes and redirect
// (checkSPFReach): it is refused when receivers would treat it as broken,
// when it passes servers the panel can't check (exists:, macros), or when
// its pass terms together cover too large a share of the address space.
func checkSPF(ctx context.Context, r Resolver, rec Record) Check {
	c := Check{Label: "Lets the mail server send for the domain (SPF)", Name: rec.Name, Type: "TXT", Want: rec.Value, Required: true}
	txts, err := r.LookupTXT(ctx, rec.Name)
	if err != nil && !isNotFound(err) {
		c.Found = []string{lookupFailed}
		return c
	}
	var spf []string
	for _, t := range txts {
		if f := strings.Fields(strings.ToLower(t)); len(f) > 0 && f[0] == "v=spf1" {
			spf = append(spf, t)
		}
	}
	c.Found = spf
	if len(spf) > 1 {
		c.Warn = "The domain has more than one SPF record, so receivers ignore all of them. Merge them into one."
	}
	if len(spf) != 1 {
		return c
	}
	have := map[string]bool{}
	seenAll := false
	for _, term := range strings.Fields(strings.ToLower(spf[0]))[1:] {
		if spfModifier(term) {
			continue // modifiers such as exp= may sit anywhere (section 6)
		}
		if seenAll {
			c.Warn = "The record has " + term + " after its all term. Receivers stop at all, so nothing after it is ever used. Move all to the end."
			return c
		}
		q, mech := spfQualifier(term)
		if mech == "all" {
			seenAll = true
			if q != '-' && q != '~' {
				c.Warn = "The record's " + term + " lets any server on the internet send as the domain. End it with -all or ~all instead."
				return c
			}
			continue
		}
		if q == '+' && spfEveryAddress(mech) {
			c.Warn = "The record's " + term + " lets any server on the internet send as the domain. Remove it."
			return c
		}
		if q == '+' {
			have[mech] = true
		}
	}
	for _, term := range strings.Fields(strings.ToLower(rec.Value))[1:] {
		if _, mech := spfQualifier(term); mech == "all" || spfModifier(term) {
			continue
		}
		if !have[strings.TrimPrefix(term, "+")] {
			return c
		}
	}
	if !seenAll {
		return c
	}
	// The terms above are read as written. Receivers also follow include:
	// and redirect=, so the record is walked the way they evaluate it.
	problem, inconclusive := checkSPFReach(ctx, r, rec.Name, spf[0])
	switch {
	case inconclusive:
		c.Found = []string{lookupFailed}
	case problem != "":
		c.Warn = problem
	default:
		c.OK = true
	}
	return c
}

// spfQualifier splits an SPF mechanism into its qualifier, '+' when none is
// written (RFC 7208 section 4.6.2), and the mechanism itself.
func spfQualifier(term string) (byte, string) {
	if term != "" && strings.IndexByte("+-~?", term[0]) >= 0 {
		return term[0], term[1:]
	}
	return '+', term
}

// spfModifier reports whether a term is a modifier, name=value (RFC 7208
// section 4.6.1), rather than a mechanism. A mechanism has no "=" before its
// first ":" or "/".
func spfModifier(term string) bool {
	i := strings.IndexAny(term, "=:/")
	return i > 0 && term[i] == '='
}

// spfEveryAddress reports whether an ip4 or ip6 mechanism covers every
// address, such as ip4:0.0.0.0/0.
func spfEveryAddress(mech string) bool {
	v, ok := strings.CutPrefix(mech, "ip4:")
	if !ok {
		if v, ok = strings.CutPrefix(mech, "ip6:"); !ok {
			return false
		}
	}
	_, n, err := net.ParseCIDR(v)
	if err != nil {
		return false
	}
	ones, _ := n.Mask.Size()
	return ones == 0
}

// checkDMARC passes when the domain has exactly one DMARC record with a
// policy. It follows RFC 9989 (May 2026), which obsoletes RFC 7489: section
// 4.10 discards the records when one name has more than one, and section
// 4.10.1 treats a record with no valid p= as p=none when it names a valid rua=
// report address, and as no DMARC at all otherwise. Tags are read wherever
// they sit in the record. reject and quarantine pass cleanly. p=none passes
// with a warning: it meets the large mailbox providers' sender rules, but it
// only reports, so mail forged with the customer's domain is still
// delivered. t=y (test mode, section 4.7) also warns, because receivers then
// apply the policy one step lower. RFC 9989 dropped pct=, but receivers that
// still follow RFC 7489 read it, so pct= below 100 warns too. An sp= or np=
// weaker than p= warns as well: receivers apply it to subdomains.
func checkDMARC(ctx context.Context, r Resolver, rec Record) Check {
	c := Check{Label: "Tells receivers what to do with mail that fails (DMARC)", Name: rec.Name, Type: "TXT", Want: rec.Value, Required: true}
	txts, err := r.LookupTXT(ctx, rec.Name)
	if err != nil && !isNotFound(err) {
		c.Found = []string{lookupFailed}
		return c
	}
	var dmarc []string
	for _, t := range txts {
		if k, v, ok := strings.Cut(strings.Split(t, ";")[0], "="); ok && strings.EqualFold(strings.TrimSpace(k), "v") && strings.TrimSpace(v) == "DMARC1" {
			dmarc = append(dmarc, t)
		}
	}
	c.Found = dmarc
	if len(dmarc) > 1 {
		c.Warn = "The domain has more than one DMARC record, so receivers ignore all of them. Keep one."
	}
	if len(dmarc) != 1 {
		return c
	}
	// A tag given twice has no defined meaning: RFC 7489 section 6.3 gives
	// each tag one value, and receivers differ (Stalwart reads "p=reject;
	// p=none" as no policy at all). So such a record is refused, not read
	// by its first value.
	tags := map[string]string{}
	for _, part := range strings.Split(dmarc[0], ";")[1:] {
		if k, v, ok := strings.Cut(part, "="); ok {
			k = strings.ToLower(strings.TrimSpace(k))
			if _, dup := tags[k]; dup || k == "v" {
				c.Warn = "The record has the " + k + "= tag more than once, so receivers may ignore the record or read a different policy. Keep one " + k + "= tag."
				return c
			}
			tags[k] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	switch tags["p"] {
	case "reject", "quarantine":
		c.OK = true
	case "none":
		c.OK = true
		c.Warn = noneWarn
		return c
	default:
		if hasMailtoURI(tags["rua"]) {
			c.OK = true
			c.Warn = "The record has no valid p= policy, so receivers treat it as p=none, which only reports. Add p=quarantine or p=reject."
			return c
		}
		c.Warn = "The record has no valid p= policy (reject, quarantine or none), so receivers ignore it. Add p=quarantine or p=reject."
		return c
	}
	// sp= sets the policy for subdomains and np= for subdomains that don't
	// exist (RFC 9989 sections 4.7 and 4.8), and receivers, Stalwart among
	// them, apply it in place of p=. So a weaker one lets mail forged From
	// a subdomain, or from any made-up one, through, and gets the same
	// kind of note as p=none.
	strength := map[string]int{"none": 0, "quarantine": 1, "reject": 2}
	for _, sub := range []struct{ tag, what string }{
		{"sp", "its subdomains, such as anything.your-domain"},
		{"np", "subdomains that don't exist, which anyone can make up"},
	} {
		if v, ok := tags[sub.tag]; ok {
			if n, valid := strength[v]; valid && n < strength[tags["p"]] {
				effect := "still reaches inboxes"
				if v == "quarantine" {
					effect = "goes to spam instead of being refused"
				}
				c.Warn = "The record's " + sub.tag + "=" + v + " is weaker than its p=" + tags["p"] + ", so mail forged From " + sub.what + ", " + effect + ". Remove " + sub.tag + "=, or set it to " + tags["p"] + "."
				return c
			}
		}
	}
	if tags["t"] == "y" {
		c.Warn = "The t=y tag turns on test mode: receivers apply the policy one step lower, so reject acts as quarantine and quarantine as none. Remove it, or set t=n, so the policy is applied as written."
		return c
	}
	if pct, ok := tags["pct"]; ok && pct != "100" {
		c.Warn = "The pct tag applies the policy to only part of the failing mail. Remove it, or set it to 100, so the policy covers all of it."
	}
	return c
}

const noneWarn = "The policy is p=none, which only reports. Mail forged with your domain still reaches inboxes until you change it to quarantine or reject."

// hasMailtoURI reports whether a rua= value holds at least one mailto: URI
// with an address in it.
func hasMailtoURI(v string) bool {
	for _, u := range strings.Split(v, ",") {
		u = strings.TrimSpace(u)
		if len(u) > len("mailto:") && strings.EqualFold(u[:len("mailto:")], "mailto:") && strings.Contains(u, "@") {
			return true
		}
	}
	return false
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
