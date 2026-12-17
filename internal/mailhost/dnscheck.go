package mailhost

import (
	"context"
	"errors"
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
	Required bool // mail won't work, or the domain isn't proven, without it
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
			out = append(out, checkTXT(ctx, r, rec, "Lets the mail server send for the domain (SPF)", func(t string) bool {
				return strings.Join(strings.Fields(t), " ") == strings.Join(strings.Fields(rec.Value), " ")
			}))
		case rec.Type == "TXT" && strings.Contains(rec.Name, "._domainkey."):
			want := dkimKey(rec.Value)
			out = append(out, checkTXT(ctx, r, rec, "Signs outgoing mail (DKIM)", func(t string) bool {
				return want != "" && dkimKey(t) == want
			}))
		case rec.Type == "TXT" && rec.Name == "_dmarc."+domain:
			out = append(out, checkTXT(ctx, r, rec, "Tells receivers what to do with mail that fails (DMARC)", func(t string) bool {
				return strings.HasPrefix(strings.TrimSpace(t), "v=DMARC1")
			}))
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

func checkMX(ctx context.Context, r Resolver, rec Record) Check {
	c := Check{Label: "Sends the domain's mail to the mail server", Name: rec.Name, Type: "MX", Want: rec.Value, Required: true}
	f := strings.Fields(rec.Value)
	host := strings.ToLower(f[len(f)-1])
	mxs, err := r.LookupMX(ctx, rec.Name)
	if err != nil && !isNotFound(err) {
		c.Found = []string{"lookup failed"}
		return c
	}
	for _, mx := range mxs {
		h := trimDot(strings.ToLower(mx.Host))
		c.Found = append(c.Found, h)
		if h == host {
			c.OK = true
		}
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
