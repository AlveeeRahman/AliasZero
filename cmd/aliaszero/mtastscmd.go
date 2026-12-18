package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
)

// mtaSTS prints the DNS records, the policy file and the Worker settings
// that turn on MTA-STS and TLS reporting for a domain.
func mtaSTS(args []string, out io.Writer, lookup dnsLookup, now time.Time) error {
	fs := flag.NewFlagSet("mta-sts", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	env := fs.String("env", DefaultEnvFile, "settings file, read for ALIASZERO_DOMAIN when --domain is not given")
	domain := fs.String("domain", "", "your mail domain (default: ALIASZERO_DOMAIN from --env)")
	mxList := fs.String("mx", "", "comma-separated MX host names or *.patterns (default: the domain's MX records)")
	mode := fs.String("mode", mtasts.ModeTesting, "testing or enforce")
	maxAge := fs.Duration("max-age", 0, "how long senders keep the policy (default 24h in testing, 168h in enforce)")
	report := fs.String("report", "", "where TLS reports go, mailto:ADDRESS or https://URL (default mailto:tls-reports@DOMAIN)")
	id := fs.String("id", "", "record id, 1 to 32 letters and digits (default: from the current time)")
	exact := fs.Bool("exact-mx", false, "list each MX host by name, even when they share one provider parent")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\nusage: aliaszero mta-sts [--domain D] [--mx HOSTS] [--exact-mx] [--mode testing|enforce] [--max-age 24h] [--report mailto:A] [--id ID]", err)
	}
	if *domain == "" {
		cfg, err := loadConfig(*env)
		if err != nil {
			return fmt.Errorf("give --domain, or a settings file with ALIASZERO_DOMAIN: %w", err)
		}
		*domain = cfg.Domain
	}
	d, err := mtasts.Host(*domain)
	if err != nil {
		return fmt.Errorf("%q is not a domain name", *domain)
	}
	if *mode != mtasts.ModeTesting && *mode != mtasts.ModeEnforce {
		return fmt.Errorf("--mode must be testing or enforce, not %q", *mode)
	}
	if *maxAge == 0 {
		*maxAge = 24 * time.Hour
		if *mode == mtasts.ModeEnforce {
			*maxAge = 7 * 24 * time.Hour
		}
	}
	var mx []string
	if *mxList != "" {
		for _, m := range strings.Split(*mxList, ",") {
			if m = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m), ".")); m != "" {
				mx = append(mx, m)
			}
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		hosts, err := lookup.MX(ctx, d)
		cancel()
		if err != nil || len(hosts) == 0 {
			return fmt.Errorf("could not read the MX records of %s (%v), give them with --mx", d, err)
		}
		for _, h := range hosts {
			mx = append(mx, strings.ToLower(strings.TrimSuffix(h, ".")))
		}
		if !*exact {
			mx = widenMX(mx, d)
		}
	}
	p := mtasts.Policy{Mode: *mode, MX: mx, MaxAge: maxAge.Round(time.Second)}
	if err := p.Validate(); err != nil {
		return err
	}
	if p.MaxAge == 0 {
		// Valid for a received policy, but a policy of our own that senders
		// keep for no time protects nothing.
		return errors.New("--max-age must be more than 0, or senders keep the policy for no time at all")
	}
	if *id == "" {
		*id = mtasts.NewID(now)
	}
	stsTXT, err := mtasts.Record(*id)
	if err != nil {
		return err
	}
	if *report == "" {
		*report = "mailto:tls-reports@" + d
	}
	rptTXT, err := mtasts.ReportRecord(*report)
	if err != nil {
		return err
	}
	if len(stsTXT) > 255 || len(rptTXT) > 255 {
		return errors.New("a record is longer than 255 characters, use a shorter --report")
	}
	fmt.Fprintf(out, `MTA-STS and TLS reporting for %[1]s, mode %[2]s

1. DNS records (TXT):
   _mta-sts.%[1]s     "%[3]s"
   _smtp._tls.%[1]s   "%[4]s"

2. Serve this file at %[5]s
   over HTTPS with a valid certificate for mta-sts.%[1]s, as text/plain,
   with no redirect. Lines end in CRLF.
-----
%[6]s-----

   With the Worker in workers/mta-sts, set these variables instead of
   copying the file, and add mta-sts.%[1]s as its custom domain:
   MODE = "%[2]s"
   MX = "%[7]s"
   MAX_AGE = "%[8]d"

3. Make sure %[9]s reaches you. Reports come once a day from
   senders that support TLS reporting.

4. Check: aliaszero doctor

`, d, *mode, stsTXT, rptTXT, mtasts.URL(d), p.Text(), strings.Join(mx, ","), int64(p.MaxAge/time.Second), strings.TrimPrefix(*report, "mailto:"))
	if *mode == mtasts.ModeTesting {
		fmt.Fprintln(out, "Testing mode: senders report TLS problems but still deliver. Once the reports are clean, run this again with --mode enforce and publish the new id.")
	} else {
		fmt.Fprintln(out, "Enforce mode: senders that support MTA-STS will not deliver to an MX host missing from the policy or without valid TLS. Change the id whenever you change the policy.")
	}
	return nil
}

// widenMX turns MX hosts that are all direct children of one provider name,
// such as route1.mx.cloudflare.net and route2.mx.cloudflare.net, into the
// single pattern *.mx.cloudflare.net. A wildcard matches one label only
// (RFC 8461 section 4.1), so the policy still covers no other host, and it
// keeps holding when the provider adds or renames a route host. Names inside
// your own domain, and parents with fewer than three labels, stay exact.
func widenMX(mx []string, domain string) []string {
	if len(mx) < 2 {
		return mx
	}
	parent := ""
	for _, h := range mx {
		i := strings.IndexByte(h, '.')
		if i <= 0 || strings.HasPrefix(h, "*.") {
			return mx
		}
		if parent == "" {
			parent = h[i+1:]
		} else if h[i+1:] != parent {
			return mx
		}
	}
	if strings.Count(parent, ".") < 2 || parent == domain || strings.HasSuffix(parent, "."+domain) || strings.HasSuffix(domain, "."+parent) {
		return mx
	}
	return []string{"*." + parent}
}
