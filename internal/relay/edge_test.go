package relay

import "testing"

func TestEdgeDMARCPass(t *testing.T) {
	const edge = "mx.cloudflare.net"
	for _, c := range []struct {
		name, ar, domain string
		want             bool
	}{
		{"pass", "mx.cloudflare.net; dmarc=pass header.from=a.example", "a.example", true},
		{"a pass hidden in a comment before the real fail",
			`mx.cloudflare.net; spf=pass (domain of "x; dmarc=pass header.from=a.example z"@evil.example) smtp.mailfrom=evil.example; dmarc=fail header.from=a.example`,
			"a.example", false},
		{"version after the authserv-id", "mx.cloudflare.net 1; dmarc=pass header.from=a.example", "a.example", true},
		{"comment before the authserv-id", "(edge) mx.cloudflare.net; dmarc=pass header.from=a.example", "a.example", true},
		{"reason comment", "mx.cloudflare.net; dmarc=pass (p=reject dis=none) header.from=a.example", "a.example", true},
		{"punycode header.from, UTF-8 domain", "mx.cloudflare.net; dmarc=pass header.from=xn--bcher-kva.example", "bücher.example", true},
		{"pass for another domain", "mx.cloudflare.net; dmarc=pass header.from=b.example", "a.example", false},
		{"fail", "mx.cloudflare.net; dmarc=fail header.from=a.example", "a.example", false},
		{"another server", "mx.other.example; dmarc=pass header.from=a.example", "a.example", false},
		{"no dmarc", "mx.cloudflare.net; spf=pass smtp.mailfrom=a.example", "a.example", false},
	} {
		raw := []byte("Authentication-Results: " + c.ar + "\r\nFrom: x@" + c.domain + "\r\n\r\nhi\r\n")
		if _, got := EdgeDMARCPass(raw, edge, c.domain); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	twice := []byte("Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=a.example\r\n" +
		"Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=a.example\r\n\r\nhi\r\n")
	if _, ok := EdgeDMARCPass(twice, edge, "a.example"); ok {
		t.Error("two headers claiming the edge's authserv-id passed")
	}
}
