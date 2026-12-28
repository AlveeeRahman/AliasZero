// Package dmarcreport reads the DMARC reports that mail providers send about
// a domain (RFC 9990, and RFC 7489 before it) and says in plain words whether
// the domain's rule can be made stricter.
//
// Anyone can send a report to a published address, so a file here is as
// little trusted as any mail: sizes are capped and every text from it is
// checked before it is shown.
package dmarcreport

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const maxXML = 32 << 20

// Report is the part of a report that matters here.
type Report struct {
	Org   string `xml:"report_metadata>org_name"`
	ID    string `xml:"report_metadata>report_id"`
	Begin int64  `xml:"report_metadata>date_range>begin"`
	End   int64  `xml:"report_metadata>date_range>end"`
	Rule  struct {
		Domain string `xml:"domain"`
		P      string `xml:"p"`
	} `xml:"policy_published"`
	Records []struct {
		IP    string `xml:"row>source_ip"`
		Count int64  `xml:"row>count"`
		DKIM  string `xml:"row>policy_evaluated>dkim"`
		SPF   string `xml:"row>policy_evaluated>spf"`
	} `xml:"record"`
}

// Read opens a report as it arrives: .xml, .xml.gz or .zip.
func Read(b []byte) (*Report, error) {
	var in io.Reader = bytes.NewReader(b)
	switch {
	case bytes.HasPrefix(b, []byte("\x1f\x8b")):
		z, err := gzip.NewReader(in)
		if err != nil {
			return nil, err
		}
		in = z
	case bytes.HasPrefix(b, []byte("PK")):
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return nil, err
		}
		if len(z.File) != 1 {
			return nil, errors.New("a report archive holds one file")
		}
		f, err := z.File[0].Open()
		if err != nil {
			return nil, err
		}
		defer f.Close()
		in = f
	}
	x, err := io.ReadAll(io.LimitReader(in, maxXML+1))
	if err != nil {
		return nil, err
	}
	if len(x) > maxXML {
		return nil, errors.New("the report is too large")
	}
	var r struct {
		XMLName xml.Name `xml:"feedback"`
		Report
	}
	if err := xml.Unmarshal(x, &r); err != nil {
		return nil, fmt.Errorf("not a DMARC report: %w", err)
	}
	r.Rule.Domain = strings.ToLower(strings.TrimSpace(r.Rule.Domain))
	if !plain(r.Rule.Domain) || r.End < r.Begin || r.Begin <= 0 {
		return nil, errors.New("not a DMARC report: the domain or the dates are missing")
	}
	return &r.Report, nil
}

func plain(s string) bool {
	return s != "" && len(s) < 254 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_')
	})
}

// Before a stricter rule is advised, the reports must cover minDays and hold
// minMails, and all but maxFail of the mail must have passed. The numbers are
// this program's own caution, no standard sets them.
const (
	minDays  = 14
	minMails = 20
	maxFail  = 0.02
)

// Explain writes what the reports say about each domain.
func Explain(w io.Writer, reports []*Report) {
	type sum struct {
		seen        map[string]bool
		days        map[string]bool
		all, failed int64
		from        map[string]int64
		rule        string
		ruleAt      int64
	}
	doms := map[string]*sum{}
	for _, r := range reports {
		s := doms[r.Rule.Domain]
		if s == nil {
			s = &sum{seen: map[string]bool{}, days: map[string]bool{}, from: map[string]int64{}}
			doms[r.Rule.Domain] = s
		}
		if key := r.Org + "\x00" + r.ID; r.ID != "" && s.seen[key] {
			continue // the same report twice
		} else {
			s.seen[key] = true
		}
		if r.End >= s.ruleAt {
			s.rule, s.ruleAt = strings.ToLower(strings.TrimSpace(r.Rule.P)), r.End
		}
		for t, n := r.Begin, 0; t <= r.End && n < 40; t, n = t+86400, n+1 {
			s.days[time.Unix(t, 0).UTC().Format(time.DateOnly)] = true
		}
		for _, x := range r.Records {
			if x.Count <= 0 || x.Count > 1<<40 {
				continue
			}
			s.all += x.Count
			// One of the two is enough for DMARC.
			if strings.TrimSpace(x.DKIM) != "pass" && strings.TrimSpace(x.SPF) != "pass" {
				s.failed += x.Count
				ip := "an unknown server"
				if a, err := netip.ParseAddr(strings.TrimSpace(x.IP)); err == nil {
					ip = a.WithZone("").String()
				}
				s.from[ip] += x.Count
			}
		}
	}
	names := make([]string, 0, len(doms))
	for d := range doms {
		names = append(names, d)
	}
	sort.Strings(names)
	for _, d := range names {
		s := doms[d]
		fmt.Fprintf(w, "%s\n", d)
		fmt.Fprintf(w, "  %d reports about %d days: %d mails said they came from %s, %d proved it and %d did not.\n", len(s.seen), len(s.days), s.all, d, s.all-s.failed, s.failed)
		ips := make([]string, 0, len(s.from))
		for ip := range s.from {
			ips = append(ips, ip)
		}
		sort.Slice(ips, func(a, b int) bool {
			if s.from[ips[a]] != s.from[ips[b]] {
				return s.from[ips[a]] > s.from[ips[b]]
			}
			return ips[a] < ips[b]
		})
		if len(ips) > 0 {
			fmt.Fprintln(w, "  These servers sent mail in your name without proof. Each one is a service of yours that is not set up, a mailing list that passed your mail on, or somebody who pretends to be you:")
			for i, ip := range ips {
				if i == 10 {
					fmt.Fprintf(w, "    and %d more\n", len(ips)-i)
					break
				}
				fmt.Fprintf(w, "    %s: %d mails\n", ip, s.from[ip])
			}
		}
		fmt.Fprintf(w, "  %s\n", advice(s.rule, len(s.days), s.all, s.failed))
	}
}

func advice(rule string, days int, all, failed int64) string {
	now := map[string]string{
		"none":       "Your rule now is p=none: mail that pretends to be you is delivered as usual.",
		"quarantine": "Your rule now is p=quarantine: mail that pretends to be you goes to spam.",
		"reject":     "Your rule now is p=reject: mail that pretends to be you is refused.",
	}[rule]
	if now == "" {
		return "The reports do not name a rule this program knows."
	}
	next := map[string]string{"none": "p=quarantine", "quarantine": "p=reject"}[rule]
	switch {
	case next == "":
		return now + " That is the strictest one, so there is nothing left to do."
	case days < minDays || all < minMails:
		return fmt.Sprintf("%s Wait before you change it. A safe answer needs reports about %d days and %d mails.", now, minDays, minMails)
	case float64(failed) > maxFail*float64(all):
		return fmt.Sprintf("%s Don't change it yet. If one of the servers above is yours, set it up first, because %s would hurt its mail. If you know none of them, they are not yours and you can go on to %s.", now, next, next)
	}
	return fmt.Sprintf("%s It is safe to go one step further: change it to %s in the TXT record _dmarc of your domain.", now, next)
}
