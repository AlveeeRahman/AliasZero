package line

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"testing"
)

// conn1 returns the one open client connection of p.
func conn1(t *testing.T, p *pair) tls.ConnectionState {
	t.Helper()
	if len(p.client.conns) != 1 {
		t.Fatalf("%d connections", len(p.client.conns))
	}
	for _, qc := range p.client.conns {
		return qc.ConnectionState().TLS
	}
	panic("unreachable")
}

func TestPQPinTakesTheMLDSACertificate(t *testing.T) {
	p := newPair(t, nil)
	pq := p.srv.Identity.PQPin
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin, PQPin: pq, Addr: p.addr}
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, pgpMail); err != nil {
		t.Fatal(err)
	}
	if len(p.h.all()) != 1 || p.smtp.n() != 0 {
		t.Fatalf("line got %d, smtp got %d", len(p.h.all()), p.smtp.n())
	}
	st := conn1(t, p)
	if st.NegotiatedProtocol != ALPN2 {
		t.Fatalf("protocol %q", st.NegotiatedProtocol)
	}
	if _, ok := st.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatalf("server key %T, want ML-DSA", st.PeerCertificates[0].PublicKey)
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("key exchange %v", st.CurveID)
	}
}

// A 2.0 client knows only the Ed25519 pin and asks for ALPN. It must still
// reach a 2.1.0 server.
func TestOldClientStillGetsTheEd25519Certificate(t *testing.T) {
	p := newPair(t, nil)
	if err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, pgpMail); err != nil {
		t.Fatal(err)
	}
	st := conn1(t, p)
	if st.NegotiatedProtocol != ALPN || st.PeerCertificates[0].PublicKey == nil {
		t.Fatalf("protocol %q", st.NegotiatedProtocol)
	}
	if _, ok := st.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); ok {
		t.Fatal("2.0 client got the ML-DSA certificate")
	}
}

// A client that knows the ML-DSA pin never settles for the Ed25519
// certificate, so a server without ALPN2 (or an attacker in the path) makes
// it fall back instead.
func TestPQPinIsNeverDowngraded(t *testing.T) {
	p := newPair(t, func(s *Server, _ *Identity) {
		old := *s.Identity
		old.PQ = nil
		s.Identity = &old
	})
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin, PQPin: p.srv.Identity.PQPin, Addr: p.addr}
	if r := fallbackCase(t, p); r != ReasonHandshake {
		t.Fatalf("reason %s", r)
	}
}

func TestWrongPQPinFallsBack(t *testing.T) {
	p := newPair(t, nil)
	p.sender.Peers[recvDomain] = Peer{Domain: recvDomain, Pin: p.srvPin, PQPin: newID(t).PQPin, Addr: p.addr}
	if r := fallbackCase(t, p); r != ReasonHandshake {
		t.Fatalf("reason %s", r)
	}
}

func TestPQKeyIsStableForALineKey(t *testing.T) {
	id := newID(t)
	again, err := NewIdentity(id.Key)
	if err != nil {
		t.Fatal(err)
	}
	if again.PQPin != id.PQPin || !ValidPin(id.PQPin) || id.PQPin == id.Pin {
		t.Fatalf("%s %s", again.PQPin, id.PQPin)
	}
}
