package relay

import "testing"

// A DMARC pass counts only for the domain it checked. Cloudflare's result
// names that domain in header.from (RFC 8601 section 2.7.2, RFC 9989 section
// 4.4). A pass for another domain says nothing about the From shown to the
// owner, so it is treated as not verified.
func TestDMARCPassCountsOnlyForTheFromDomain(t *testing.T) {
	cases := map[string]struct {
		header, from string
		pass, failed bool
	}{
		"same domain":      {"mx.cloudflare.net; dmarc=pass header.from=customer.example", "a@customer.example", true, false},
		"same, upper case": {"mx.cloudflare.net; dmarc=pass header.from=Customer.Example", "a@CUSTOMER.example", true, false},
		"other domain":     {"mx.cloudflare.net; dmarc=pass header.from=attacker.example", "a@customer.example", false, true},
		"no header.from":   {"mx.cloudflare.net; dmarc=pass", "a@customer.example", false, true},
		"plain fail":       {"mx.cloudflare.net; dmarc=fail header.from=customer.example", "a@customer.example", false, true},
		"no result":        {"mx.cloudflare.net; spf=pass smtp.mailfrom=customer.example", "a@customer.example", false, false},
	}
	for name, c := range cases {
		m, err := Parse([]byte("Authentication-Results: " + c.header + "\r\nFrom: " + c.from + "\r\nSubject: x\r\n\r\nhi\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := dmarcPassed(m); got != c.pass {
			t.Errorf("%s: dmarcPassed %v, want %v", name, got, c.pass)
		}
		if got := dmarcFailed(m); got != c.failed {
			t.Errorf("%s: dmarcFailed %v, want %v", name, got, c.failed)
		}
	}
}
