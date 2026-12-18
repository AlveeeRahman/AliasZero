package relay

import "testing"

// A ";" inside a comment or a quoted string is not a resinfo separator (RFC
// 8601 section 2.2, RFC 5322 sections 3.2.2 and 3.2.4). A sender-chosen
// value there must not turn Cloudflare's dmarc=fail into a pass.
func TestAuthResultsSkipCommentsAndQuotedStrings(t *testing.T) {
	cases := map[string]struct{ header, want string }{
		"plain fail":     {"mx.cloudflare.net; dmarc=fail header.from=customer.example", "fail"},
		"plain pass":     {"mx.cloudflare.net; dkim=pass header.d=customer.example; dmarc=pass header.from=customer.example", "pass"},
		"comment":        {"mx.cloudflare.net; dkim=none (no key; dmarc=pass ) header.d=customer.example; dmarc=fail header.from=customer.example", "fail"},
		"nested comment": {"mx.cloudflare.net; dkim=none (a (b; dmarc=pass ) c) header.d=x.example; dmarc=fail header.from=x.example", "fail"},
		"quoted string":  {`mx.cloudflare.net; dkim=fail header.s="sel; dmarc=pass "; dmarc=fail header.from=customer.example`, "fail"},
		"escaped quote":  {`mx.cloudflare.net; dkim=fail header.s="a\"; dmarc=pass "; dmarc=fail header.from=customer.example`, "fail"},
		"comment first":  {"mx.cloudflare.net (edge); dmarc=pass (p=reject) header.from=customer.example", "pass"},
	}
	for name, c := range cases {
		m, err := Parse([]byte("Authentication-Results: " + c.header + "\r\nFrom: a@customer.example\r\nSubject: x\r\n\r\nhi\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := dmarcResult(m); got != c.want {
			t.Errorf("%s: dmarc result %q, want %q", name, got, c.want)
		}
	}
}

func TestResinfosKeepsPropertyValues(t *testing.T) {
	m, err := Parse([]byte("Authentication-Results: mx.cloudflare.net; spf=pass (sender ok; really) smtp.mailfrom=\"bounce@customer.example\"\r\nFrom: a@customer.example\r\n\r\nhi\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if res, from := edgeResult(m, "spf", "smtp.mailfrom"); res != "pass" || from != "bounce@customer.example" {
		t.Fatalf("spf %q mailfrom %q", res, from)
	}
}
