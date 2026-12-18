package directsend

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// mxOf answers the MX question for domain with recs, and nothing else.
func mxOf(domain string, recs ...*net.MX) func(string) []*net.MX {
	return func(name string) []*net.MX {
		if name == domain+"." {
			return recs
		}
		return nil
	}
}

// With DANE on, the MX hosts come from the validated answer (RFC 7672
// section 2.2.1). Here the system resolver is fed a forged MX that points
// at a server with no TLSA records. It must get nothing, and the mail goes
// to the validated MX, checked by DANE.
func TestDANETakesTheMXHostsFromTheValidatingResolver(t *testing.T) {
	cert, _ := testCert(t)
	good := newMX(t, cert, &mx{starttls: true})
	evil := newMX(t, cert, &mx{starttls: true})
	spki := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
	tlsa := append([]byte{3, 1, 1}, spki[:]...)
	addr := map[string]string{"mx.mail.example": "127.0.0.1:" + good.port, "evil.attacker.example": "127.0.0.1:" + evil.port}
	s := &Sender{
		TLS:      Encrypt,
		Resolver: fakeDNS{mx: map[string][]*net.MX{"mail.example": {{Host: "evil.attacker.example.", Pref: 10}}}},
		DANE: &DANE{Timeout: 2 * time.Second, Resolver: fakeValidator(t, true, dnsmessage.RCodeSuccess, func(name string) []byte {
			if name == "_25._tcp.mx.mail.example." {
				return tlsa
			}
			return nil
		}, mxOf("mail.example", &net.MX{Host: "mx.mail.example.", Pref: 10}))},
		Dial: func(ctx context.Context, network, hostport string) (net.Conn, error) {
			h, _, _ := net.SplitHostPort(hostport)
			return (&net.Dialer{}).DialContext(ctx, network, addr[h])
		},
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatal(err)
	}
	if _, ok := evil.received(); ok {
		t.Fatal("the forged MX from the system resolver got the mail")
	}
	if _, ok := good.received(); !ok {
		t.Fatal("the validated MX did not get the mail")
	}
}

// RFC 5321 section 5.1: the hosts are tried in preference order, whatever
// order the answer lists them in. A null MX (RFC 7505) is final.
func TestDANEMXOrderAndNullMX(t *testing.T) {
	d := &DANE{Timeout: 2 * time.Second, Resolver: fakeValidator(t, true, dnsmessage.RCodeSuccess, nil, func(name string) []*net.MX {
		switch name {
		case "mail.example.":
			return []*net.MX{{Host: "c.mail.example.", Pref: 30}, {Host: "a.mail.example.", Pref: 10}, {Host: "b.mail.example.", Pref: 20}}
		case "null.example.":
			return []*net.MX{{Host: ".", Pref: 0}}
		}
		return nil
	})}
	s := &Sender{DANE: d, Resolver: fakeDNS{hosts: map[string][]string{"bare.example": {"192.0.2.1"}}}}
	hosts, secure, err := s.validatedMX(context.Background(), "mail.example")
	if err != nil || !secure || len(hosts) != 3 || hosts[0] != "a.mail.example" || hosts[1] != "b.mail.example" || hosts[2] != "c.mail.example" {
		t.Fatalf("got %v %v %v", hosts, secure, err)
	}
	_, _, err = s.validatedMX(context.Background(), "null.example")
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 556 {
		t.Fatalf("null MX: want 556, got %v", err)
	}
	// No MX records: the domain itself is the mail server (RFC 5321
	// section 5.1), when it has an address.
	hosts, _, err = s.validatedMX(context.Background(), "bare.example")
	if err != nil || len(hosts) != 1 || hosts[0] != "bare.example" {
		t.Fatalf("implicit MX: %v %v", hosts, err)
	}
}

// A failed DNSSEC check (SERVFAIL from the validating resolver) may be an
// attack, so the mail waits instead of going anywhere.
func TestDANEBogusMXWaits(t *testing.T) {
	cert, _ := testCert(t)
	m := newMX(t, cert, &mx{starttls: true})
	s := &Sender{
		TLS:      Encrypt,
		Resolver: oneMX(m.port),
		DANE:     &DANE{Timeout: 2 * time.Second, Resolver: fakeValidator(t, false, dnsmessage.RCodeServerFailure, nil, nil)},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+m.port)
		},
	}
	err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	var te *textproto.Error
	if err == nil || errors.As(err, &te) {
		t.Fatalf("want a temporary error, got %v", err)
	}
	if _, ok := m.received(); ok {
		t.Fatal("sent although the DNSSEC check failed")
	}
}

// With DANE on, TLSA records are looked up only for the hosts that will be
// tried, so a domain with a long MX list can't cause a long run of lookups.
func TestDANELooksUpOnlyTheHostsThatAreTried(t *testing.T) {
	var mu sync.Mutex
	asked := 0
	var list []*net.MX
	for i := 0; i < 3*maxMXHosts; i++ {
		list = append(list, &net.MX{Host: fmt.Sprintf("mx%d.mail.example.", i), Pref: uint16(i)})
	}
	s := &Sender{
		TLS: Encrypt,
		DANE: &DANE{Timeout: 2 * time.Second, Resolver: fakeValidator(t, true, dnsmessage.RCodeSuccess, func(name string) []byte {
			if strings.HasPrefix(name, "_25._tcp.") {
				mu.Lock()
				asked++
				mu.Unlock()
			}
			return nil
		}, mxOf("mail.example", list...))},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no network in this test")
		},
	}
	_ = s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	mu.Lock()
	defer mu.Unlock()
	if asked != maxMXHosts {
		t.Fatalf("TLSA lookups: %d, want %d", asked, maxMXHosts)
	}
}
