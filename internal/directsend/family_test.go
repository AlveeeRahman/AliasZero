package directsend

import (
	"context"
	"net"
	"testing"
)

// The IP family and source address reach the connection to the MX, so
// each sending IP can be the one its reverse DNS names.
func TestIPFamilyAndSourceReachTheDial(t *testing.T) {
	cert, pool := testCert(t)
	m := newMX(t, cert, &mx{starttls: true}) // on 127.0.0.1 only
	s := &Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true, RootCAs: pool, IPFamily: "ipv6"}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err == nil {
		t.Fatal("an IPv6-only sender reached an IPv4-only MX")
	}
	s = &Sender{Resolver: oneMX(m.port), Port: m.port, LocalOK: true, RootCAs: pool, IPFamily: "ipv4", SourceIP: net.ParseIP("127.0.0.2")}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.received(); !ok {
		t.Fatal("nothing delivered over IPv4")
	}
	if r := s.ForReports(); r.IPFamily != "ipv4" || !r.SourceIP.Equal(s.SourceIP) {
		t.Fatalf("TLS reports leave from another address: %q %v", r.IPFamily, r.SourceIP)
	}
}
