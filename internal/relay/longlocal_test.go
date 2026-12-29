package relay

import (
	"context"
	"strings"
	"testing"
)

// A From with a very long local part must still show the sender's domain to
// the owner, in the display name and in X-AliasZero-From. Cutting the end of
// a long word dropped exactly that part.
func TestALongLocalPartKeepsTheSendersDomainVisible(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("e", 950) + "@customer.example"
	raw := strings.Replace(customerMail, "From: Jane Doe <jane@customer.example>", "From: <"+long+">", 1)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(raw))); err != nil {
		t.Fatal(err)
	}
	m := header(t, f.sender.out[len(f.sender.out)-1].raw)
	for _, k := range []string{"From", "Reply-To", "X-Aliaszero-From"} {
		v := m.Header.Get(k)
		if !strings.Contains(v, "@customer.example") {
			t.Errorf("%s hides the sender's domain: %.120q...", k, v)
		}
	}
	for _, line := range strings.Split(string(f.sender.out[len(f.sender.out)-1].raw), "\r\n") {
		if len(line) > 998 {
			t.Fatalf("header line of %d octets", len(line))
		}
	}
}
