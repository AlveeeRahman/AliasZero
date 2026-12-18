package mxsec

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
)

type fakeDNS struct {
	mx     []string
	mxAD   bool
	tlsa   map[string]bool // host -> has validated TLSA
	pkix   bool            // the TLSA records use usage 1 (PKIX-EE), not 3
	txt    []string
	policy *mtasts.Policy
	calls  int
}

func (f *fakeDNS) checker() *Checker {
	return &Checker{
		Server: "127.0.0.1:53", // the trusted validating resolver; Query stands in for it
		Query: func(_ context.Context, name string, t dnsmessage.Type) (Answer, error) {
			f.calls++
			switch t {
			case dnsmessage.TypeMX:
				var rs []dnsmessage.Resource
				for _, h := range f.mx {
					rs = append(rs, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Type: dnsmessage.TypeMX},
						Body:   &dnsmessage.MXResource{MX: dnsmessage.MustNewName(h + ".")},
					})
				}
				return Answer{AD: f.mxAD, Records: rs}, nil
			case TypeTLSA:
				h := strings.TrimPrefix(name, "_25._tcp.")
				if f.tlsa[h] {
					usage := byte(3)
					if f.pkix {
						usage = 1
					}
					return Answer{AD: true, Records: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Type: TypeTLSA}, Body: &dnsmessage.UnknownResource{Type: TypeTLSA, Data: []byte{usage, 1, 1, 0xaa}}}}}, nil
				}
				return Answer{AD: true}, nil
			}
			return Answer{}, errors.New("unexpected query")
		},
		TXT: func(context.Context, string) ([]string, error) {
			if f.txt == nil {
				return nil, errors.New("no such host")
			}
			return f.txt, nil
		},
		Policy: func(context.Context, string) (mtasts.Policy, error) {
			if f.policy == nil {
				return mtasts.Policy{}, errors.New("404")
			}
			return *f.policy, nil
		},
	}
}

func TestDANEOnEveryMXIsProtected(t *testing.T) {
	f := &fakeDNS{mx: []string{"mx1.example.org", "mx2.example.org"}, mxAD: true,
		tlsa: map[string]bool{"mx1.example.org": true, "mx2.example.org": true}}
	how, err := f.checker().Protected(context.Background(), "example.org")
	if err != nil || how != "DANE" {
		t.Fatalf("%q %v", how, err)
	}
}

func TestDANENeedsSignedMXAndEveryHost(t *testing.T) {
	for name, f := range map[string]*fakeDNS{
		"unsigned MX": {mx: []string{"mx1.example.org"}, tlsa: map[string]bool{"mx1.example.org": true}},
		"one host without TLSA": {mx: []string{"mx1.example.org", "mx2.example.org"}, mxAD: true,
			tlsa: map[string]bool{"mx1.example.org": true}},
	} {
		if _, err := f.checker().Protected(context.Background(), "example.org"); !errors.Is(err, ErrUnprotected) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// RFC 7672 section 3.1.3: SMTP clients use only DANE-TA(2) and DANE-EE(3).
// Records with the PKIX usages 0 and 1 are unusable, so they are not DANE.
func TestPKIXUsagesAreNotDANE(t *testing.T) {
	f := &fakeDNS{mx: []string{"mx1.example.org"}, mxAD: true, pkix: true,
		tlsa: map[string]bool{"mx1.example.org": true}}
	if how, err := f.checker().Protected(context.Background(), "example.org"); !errors.Is(err, ErrUnprotected) {
		t.Fatalf("TLSA usage 1 only counted as %q %v", how, err)
	}
}

// The AD bit is only worth anything from a validating resolver that is
// trusted and reached over a safe path (RFC 7672 section 2.1.1, RFC 4033
// section 4.9.3). Without one set, DANE is not counted.
func TestDANENeedsTheTrustedResolver(t *testing.T) {
	f := &fakeDNS{mx: []string{"mx1.example.org"}, mxAD: true,
		tlsa: map[string]bool{"mx1.example.org": true}}
	c := f.checker()
	c.Server = ""
	if how, err := c.Protected(context.Background(), "example.org"); !errors.Is(err, ErrUnprotected) {
		t.Fatalf("an AD bit from /etc/resolv.conf counted as %q %v", how, err)
	}
}

func TestMTASTSEnforceIsProtected(t *testing.T) {
	f := &fakeDNS{mx: []string{"mx1.example.org"}, txt: []string{"v=STSv1; id=20261216T000000"},
		policy: &mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"*.example.org"}, MaxAge: 7 * 24 * time.Hour}}
	how, err := f.checker().Protected(context.Background(), "Example.org.")
	if err != nil || how != "MTA-STS enforce" {
		t.Fatalf("%q %v", how, err)
	}
}

func TestMTASTSTestingOrUncoveredIsNotProtected(t *testing.T) {
	cases := map[string]*fakeDNS{
		"testing mode": {mx: []string{"mx1.example.org"}, txt: []string{"v=STSv1; id=1"},
			policy: &mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"*.example.org"}, MaxAge: time.Hour}},
		"MX not in policy": {mx: []string{"mx1.other.example"}, txt: []string{"v=STSv1; id=1"},
			policy: &mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"*.example.org"}, MaxAge: time.Hour}},
		"no policy file": {mx: []string{"mx1.example.org"}, txt: []string{"v=STSv1; id=1"}},
		"two records": {mx: []string{"mx1.example.org"}, txt: []string{"v=STSv1; id=1", "v=STSv1; id=2"},
			policy: &mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"*.example.org"}, MaxAge: time.Hour}},
		"nothing": {mx: []string{"mx1.example.org"}},
	}
	for name, f := range cases {
		if _, err := f.checker().Protected(context.Background(), "example.org"); !errors.Is(err, ErrUnprotected) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestResultsAreKeptForTheTTL(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeDNS{mx: []string{"mx1.example.org"}, mxAD: true, tlsa: map[string]bool{"mx1.example.org": true}}
	c := f.checker()
	c.Now = func() time.Time { return now }
	c.Protected(context.Background(), "example.org")
	c.Protected(context.Background(), "example.org")
	if f.calls != 2 {
		t.Fatalf("queries %d, want 2 (one MX, one TLSA)", f.calls)
	}
	now = now.Add(11 * time.Minute)
	c.Protected(context.Background(), "example.org")
	if f.calls != 4 {
		t.Fatalf("queries %d after the TTL, want 4", f.calls)
	}
}

func reply(t *testing.T, h dnsmessage.Header, q dnsmessage.Question, tlsa int) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, h)
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	for i := 0; i < tlsa; i++ {
		b.UnknownResource(dnsmessage.ResourceHeader{Name: q.Name, Type: TypeTLSA, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.UnknownResource{Type: TypeTLSA, Data: []byte{3, 1, 1, 0xaa}})
	}
	m, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestParseReply(t *testing.T) {
	qn := dnsmessage.MustNewName("_25._tcp.mx1.example.org.")
	q := dnsmessage.Question{Name: qn, Type: TypeTLSA, Class: dnsmessage.ClassINET}

	a, done, err := parseReply(reply(t, dnsmessage.Header{ID: 7, Response: true, AuthenticData: true}, q, 2), 7, qn, TypeTLSA)
	if !done || err != nil || !a.AD || len(a.Records) != 2 {
		t.Fatalf("good reply: %+v %v %v", a, done, err)
	}
	if _, done, _ := parseReply(reply(t, dnsmessage.Header{ID: 8, Response: true}, q, 1), 7, qn, TypeTLSA); done {
		t.Fatal("a reply with another id was taken")
	}
	if _, done, err := parseReply(reply(t, dnsmessage.Header{ID: 7, Response: true, Truncated: true}, q, 0), 7, qn, TypeTLSA); !done || err == nil {
		t.Fatal("a truncated reply was taken as complete")
	}
	a, done, err = parseReply(reply(t, dnsmessage.Header{ID: 7, Response: true, RCode: dnsmessage.RCodeNameError, AuthenticData: true}, q, 0), 7, qn, TypeTLSA)
	if !done || err != nil || len(a.Records) != 0 {
		t.Fatalf("NXDOMAIN: %+v %v", a, err)
	}
	if _, done, err := parseReply(reply(t, dnsmessage.Header{ID: 7, Response: true, RCode: dnsmessage.RCodeServerFailure}, q, 0), 7, qn, TypeTLSA); !done || err == nil {
		t.Fatal("SERVFAIL was not an error")
	}
}

func TestResolvConf(t *testing.T) {
	if got := resolvConf("/does/not/exist"); got != "127.0.0.1:53" {
		t.Fatal(got)
	}
}
