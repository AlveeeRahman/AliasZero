package mailhost

import (
	"context"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ipDNS is fakeDNS with address lookups, as net.Resolver has.
type ipDNS struct {
	fakeDNS
	ip map[string][]netip.Addr
}

func (f *ipDNS) LookupNetIP(_ context.Context, _, n string) ([]netip.Addr, error) {
	if v, ok := f.ip[n]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: n, IsNotFound: true}
}

// The panel read only the top record's own terms, so records that let
// every server pass went through: an include: of a record ending in +all,
// exists: on a name that always resolves, two ranges that together cover
// the whole IPv4 space, and a/0. A receiver follows include: and redirect=
// (RFC 7208 sections 5.2 and 6.1), so the panel now walks the record the
// same way: within the 10-lookup limit (section 4.6.4), finding loops,
// refusing exists: and macros (section 7), which it can't check, and
// refusing pass terms that together cover more than an IPv4 /8 or an IPv6
// /32. Includes that lead to no record make receivers treat the whole
// record as broken, so they are refused with the reason too.
func TestSPFWalkRefusesRecordsThatLetEveryServerSend(t *testing.T) {
	txt := map[string][]string{
		"allow.evil.test":     {"v=spf1 +all"},
		"deep.evil.test":      {"v=spf1 include:allow.evil.test -all"},
		"mail.example.net":    {"v=spf1 ip4:198.51.100.0/24 ip6:2001:db8:1::/48 -all"},
		"neutral.example.net": {"v=spf1 ip4:198.51.100.0/24 ?all"},
		"loop.example.net":    {"v=spf1 include:loop2.example.net -all"},
		"loop2.example.net":   {"v=spf1 include:loop.example.net -all"},
		"redir.example.net":   {"v=spf1 redirect=allow.evil.test"},
		"two.example.net":     {"v=spf1 -all", "v=spf1 ~all"},
	}
	for i := 1; i <= 11; i++ {
		txt["c"+string(rune('a'+i))+".example.net"] = []string{"v=spf1 ip4:198.51.100." + string(rune('0'+i%10)) + " -all"}
	}
	many := "v=spf1 mx"
	for i := 1; i <= 10; i++ {
		many += " include:c" + string(rune('a'+i)) + ".example.net"
	}
	many += " -all"
	for _, tc := range []struct {
		rec  string
		ok   bool
		warn string // part of the reason, "" for none
	}{
		{"v=spf1 mx -all", true, ""},
		{"v=spf1 mx include:mail.example.net -all", true, ""},
		{"v=spf1 mx include:neutral.example.net -all", true, ""},
		{"v=spf1 mx ip4:203.0.113.0/24 ip4:10.0.0.0/9 ip6:2001:db8::/33 -all", true, ""},
		{"v=spf1 ip4:10.0.0.0/8 -all", false, ""}, // leaves the mail server out
		{"v=spf1 mx -include:allow.evil.test -all", true, ""},
		{"v=spf1 mx -exists:any.evil.test -all", true, ""},
		{"v=spf1 mx include:allow.evil.test -all", false, "large share"},
		{"v=spf1 mx include:deep.evil.test -all", false, "large share"},
		{"v=spf1 mx exists:any.evil.test -all", false, "exists:"},
		{"v=spf1 mx include:%{d}.evil.test -all", false, "macro"},
		{"v=spf1 mx ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all", false, "large share"},
		{"v=spf1 mx ip4:10.0.0.0/8 ip4:11.0.0.0/8 -all", false, "large share"},
		{"v=spf1 mx ip6:2000::/3 -all", false, "large share"},
		{"v=spf1 mx a/0 -all", false, "large share"},
		{"v=spf1 mx a:example.test/1 -all", false, "large share"},
		{"v=spf1 mx a//0 -all", false, "large share"},
		{"v=spf1 mx/0 mx -all", false, "large share"},
		{"v=spf1 mx include:nothing.example.net -all", false, "no SPF record"},
		{"v=spf1 mx include:two.example.net -all", false, "more than one SPF record"},
		{"v=spf1 mx include:loop.example.net -all", false, "includes itself"},
		{"v=spf1 mx include:example.test -all", false, "includes itself"},
		{many, false, "DNS lookups"},
		{"v=spf1 mx a/33 -all", false, "range length"},
		{"v=spf1 mx ip4:1.2.3.4/40 -all", false, "valid address range"},
		{"v=spf1 mx foo:bar -all", false, "not an SPF term"},
	} {
		dns := &fakeDNS{txt: map[string][]string{}, mx: map[string][]*net.MX{}}
		for k, v := range txt {
			dns.txt[k] = v
		}
		dns.txt["example.test"] = []string{tc.rec}
		c := checkSPF(context.Background(), dns, Record{Name: "example.test", Type: "TXT", Value: "v=spf1 mx -all"})
		if c.OK != tc.ok || (tc.warn == "") != (c.Warn == "") || !strings.Contains(c.Warn, tc.warn) {
			t.Errorf("%q: ok=%v warn=%q, want ok=%v warn containing %q", tc.rec, c.OK, c.Warn, tc.ok, tc.warn)
		}
	}
}

// With address lookups (net.Resolver has them), an a or mx term with a
// short prefix counts every host it names: three MX hosts at /9 cover more
// than a /8 together, one does not. A name with no address yet counts as
// one host, because it can get one without the SPF record changing.
func TestSPFWalkCountsEveryHostOfAnMXTerm(t *testing.T) {
	dns := &ipDNS{fakeDNS: fakeDNS{txt: map[string][]string{}, mx: map[string][]*net.MX{
		"one.example.net":   {{Host: "m1.example.net.", Pref: 10}},
		"three.example.net": {{Host: "m1.example.net.", Pref: 10}, {Host: "m2.example.net.", Pref: 20}, {Host: "m3.example.net.", Pref: 30}},
	}}, ip: map[string][]netip.Addr{
		"m1.example.net": {netip.MustParseAddr("192.0.2.1")},
		"m2.example.net": {netip.MustParseAddr("100.64.0.1")},
		"m3.example.net": {netip.MustParseAddr("203.0.113.1")},
	}}
	for rec, ok := range map[string]bool{
		"v=spf1 mx mx:one.example.net/9 -all":      true,
		"v=spf1 mx mx:three.example.net/9 -all":    false,
		"v=spf1 mx mx:three.example.net/24 -all":   true,
		"v=spf1 mx a/0 -all":                       false, // no A record yet
		"v=spf1 mx a:nothing.example.net//16 -all": false,
	} {
		dns.txt["example.test"] = []string{rec}
		if c := checkSPF(context.Background(), dns, Record{Name: "example.test", Type: "TXT", Value: "v=spf1 mx -all"}); c.OK != ok {
			t.Errorf("%q: ok=%v warn=%q, want ok=%v", rec, c.OK, c.Warn, ok)
		}
	}
}

// A lookup that fails in an include makes the check prove nothing, so the
// daily check doesn't mark a good domain as broken.
func TestSPFWalkLookupFailureIsNotAVerdict(t *testing.T) {
	dns := &brokenTXT{fakeDNS: fakeDNS{txt: map[string][]string{"example.test": {"v=spf1 mx include:down.example.net -all"}}, mx: map[string][]*net.MX{}}, broken: "down.example.net"}
	c := checkSPF(context.Background(), dns, Record{Name: "example.test", Type: "TXT", Value: "v=spf1 mx -all"})
	if c.OK || len(c.Found) != 1 || c.Found[0] != lookupFailed {
		t.Fatalf("got %+v, want an inconclusive check", c)
	}
}

type brokenTXT struct {
	fakeDNS
	broken string
}

func (f *brokenTXT) LookupTXT(ctx context.Context, n string) ([]string, error) {
	if n == f.broken {
		return nil, &net.DNSError{Err: "server misbehaving", Name: n, IsTemporary: true}
	}
	return f.fakeDNS.LookupTXT(ctx, n)
}

// Ranges are counted once each, nested or repeated, and a record with
// thousands of them is checked quickly: the panel and the daily check run
// it on records the customer writes.
func TestSPFWalkCountsRangesOnceAndStaysCheap(t *testing.T) {
	w := &spfWalk{}
	for _, p := range []string{"10.0.0.0/9", "10.1.0.0/16", "10.0.0.0/9", "10.2.3.4/32", "11.0.0.0/24", "2001:db8::/32", "2001:db8:1::/48"} {
		w.ranges = append(w.ranges, netip.MustParsePrefix(p))
	}
	w.extraV4, w.extraV6 = new(big.Int), new(big.Int)
	v4, v6 := w.size()
	if v4.Int64() != 1<<23+256 || v6.Cmp(new(big.Int).Lsh(big.NewInt(1), 96)) != 0 {
		t.Fatalf("v4 %v v6 %v", v4, v6)
	}
	rec := "v=spf1 mx"
	for i := 0; i < 20000; i++ {
		rec += " ip4:198.51." + strconv.Itoa(i/256%256) + "." + strconv.Itoa(i%256)
	}
	rec += " -all"
	dns := &fakeDNS{txt: map[string][]string{"example.test": {rec}}, mx: map[string][]*net.MX{}}
	start := time.Now()
	if c := checkSPF(context.Background(), dns, Record{Name: "example.test", Type: "TXT", Value: "v=spf1 mx -all"}); !c.OK {
		t.Fatalf("refused: %q", c.Warn)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
}

// ptr is refused: RFC 7208 section 5.5 says it SHOULD NOT be used, it is
// slow and unreliable, and many receivers skip it. Terms whose DNS lookups
// come back empty ("void lookups") are counted over the whole walk, because
// a receiver testing a server that matches nothing evaluates every term,
// and past two it stops with a permanent error (section 4.6.4), which DMARC
// counts as a failure.
func TestSPFWalkRefusesPtrAndTooManyVoidLookups(t *testing.T) {
	dns := &ipDNS{fakeDNS: fakeDNS{txt: map[string][]string{
		"inc.example.net":  {"v=spf1 ptr -all"},
		"void.example.net": {"v=spf1 a:v4.example.net a:v5.example.net -all"},
	}, mx: map[string][]*net.MX{
		"example.test": {{Host: "mail.example.test.", Pref: 10}},
	}}, ip: map[string][]netip.Addr{
		"mail.example.test": {netip.MustParseAddr("192.0.2.1")},
		"ok.example.net":    {netip.MustParseAddr("192.0.2.2")},
	}}
	for _, tc := range []struct {
		rec  string
		ok   bool
		warn string
	}{
		{"v=spf1 mx -all", true, ""},
		{"v=spf1 mx a:ok.example.net -all", true, ""},
		{"v=spf1 mx a:v1.example.net a:v2.example.net -all", true, ""},
		{"v=spf1 mx ptr -all", false, "ptr"},
		{"v=spf1 mx ptr:example.test -all", false, "ptr"},
		{"v=spf1 mx -ptr -all", false, "ptr"},
		{"v=spf1 mx include:inc.example.net -all", false, "ptr"},
		{"v=spf1 mx a:v1.example.net a:v2.example.net a:v3.example.net -all", false, "no answer"},
		{"v=spf1 mx -a:v1.example.net ~a:v2.example.net ?a:v3.example.net -all", false, "no answer"},
		{"v=spf1 mx mx:v1.example.net mx:v2.example.net mx:v3.example.net -all", false, "no answer"},
		{"v=spf1 mx a:v1.example.net include:void.example.net -all", false, "no answer"},
		{"v=spf1 mx -exists:v1.example.net -exists:v2.example.net -exists:v3.example.net -all", false, "no answer"},
	} {
		dns.txt["example.test"] = []string{tc.rec}
		c := checkSPF(context.Background(), dns, Record{Name: "example.test", Type: "TXT", Value: "v=spf1 mx -all"})
		if c.OK != tc.ok || (tc.warn == "") != (c.Warn == "") || !strings.Contains(c.Warn, tc.warn) {
			t.Errorf("%q: ok=%v warn=%q, want ok=%v warn containing %q", tc.rec, c.OK, c.Warn, tc.ok, tc.warn)
		}
	}
}
