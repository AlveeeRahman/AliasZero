package dmarcreport

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"
)

const day = 86400

func report(id, p string, begin int64, rows string) []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0"?><feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0"><report_metadata><org_name>big.example</org_name><report_id>%s</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>
<policy_published><domain>Shop.example</domain><p>%s</p></policy_published>%s</feedback>`, id, begin, begin+day-1, p, rows))
}

func row(ip string, n int, dkim, spf string) string {
	return fmt.Sprintf(`<record><row><source_ip>%s</source_ip><count>%d</count><policy_evaluated><disposition>none</disposition><dkim>%s</dkim><spf>%s</spf></policy_evaluated></row></record>`, ip, n, dkim, spf)
}

func explain(t *testing.T, files ...[]byte) string {
	t.Helper()
	var rs []*Report
	for _, f := range files {
		r, err := Read(f)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	var b strings.Builder
	Explain(&b, rs)
	return b.String()
}

func days(n int, p, rows string) (out [][]byte) {
	for i := 0; i < n; i++ {
		out = append(out, report(fmt.Sprint(i), p, 1_790_000_000/day*day+int64(i)*day, rows))
	}
	return out
}

func TestAdvice(t *testing.T) {
	good := row("192.0.2.1", 9, "pass", "fail") + row("192.0.2.2", 1, "fail", "pass")
	for _, c := range []struct {
		files [][]byte
		want  string
	}{
		{days(14, "none", good), "change it to p=quarantine"},
		{days(14, "quarantine", good), "change it to p=reject"},
		{days(14, "reject", good), "nothing left to do"},
		{days(3, "quarantine", good), "Wait before you change it"},
		{days(14, "quarantine", good+row("198.51.100.7", 4, "fail", "fail")), "Don't change it yet"},
		{days(14, "odd", good), "do not name a rule"},
	} {
		if got := explain(t, c.files...); !strings.Contains(got, c.want) {
			t.Errorf("want %q in\n%s", c.want, got)
		}
	}
	got := explain(t, days(14, "none", good+row("198.51.100.7", 4, "fail", "fail"))...)
	if !strings.Contains(got, "14 reports about 14 days: 196 mails") || !strings.Contains(got, "198.51.100.7: 56 mails") {
		t.Error(got)
	}
}

func TestTheSameReportCountsOnce(t *testing.T) {
	f := report("a", "none", 1_790_000_000, row("192.0.2.1", 5, "pass", "pass"))
	if got := explain(t, f, f); !strings.Contains(got, "1 reports") || !strings.Contains(got, ": 5 mails") {
		t.Error(got)
	}
}

func TestFormsAReportArrivesIn(t *testing.T) {
	x := report("a", "none", 1_790_000_000, row("192.0.2.1", 5, "pass", "pass"))
	var g, z bytes.Buffer
	gw := gzip.NewWriter(&g)
	_, _ = gw.Write(x)
	gw.Close()
	zw := zip.NewWriter(&z)
	f, _ := zw.Create("big.example!shop.example!1!2.xml")
	_, _ = f.Write(x)
	zw.Close()
	for _, b := range [][]byte{x, g.Bytes(), z.Bytes()} {
		if r, err := Read(b); err != nil || r.Rule.Domain != "shop.example" {
			t.Error(err)
		}
	}
}

func TestHostileReports(t *testing.T) {
	bad := report("a", "none", 1_790_000_000, "")
	var g bytes.Buffer
	gw := gzip.NewWriter(&g)
	for i := 0; i < 40; i++ {
		_, _ = gw.Write(make([]byte, 1<<20))
	}
	gw.Close()
	for name, b := range map[string][]byte{
		"empty": nil, "text": []byte("hello"), "html": []byte("<html></html>"), "large": g.Bytes(),
		"escape codes in the domain": bytes.Replace(bad, []byte("Shop.example"), []byte("a&#x9b;2J"), 1),
		"no dates":                   bytes.Replace(bad, []byte("<begin>"), []byte("<x>"), 1),
	} {
		if _, err := Read(b); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	got := explain(t, report("a", "none", 1_790_000_000, row("not an &#x202e;address", 1, "fail", "fail")+row("192.0.2.1", -5, "pass", "pass")))
	if !strings.Contains(got, "an unknown server: 1 mails") || !strings.Contains(got, ": 1 mails said") {
		t.Error(got)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(report("a", "none", 1_790_000_000, row("192.0.2.1", 5, "pass", "pass")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := Read(b); err == nil {
			Explain(&strings.Builder{}, []*Report{r})
		}
	})
}
