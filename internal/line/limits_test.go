package line

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

func TestEnvelopeAddressesMustBePlain(t *testing.T) {
	for _, bad := range []Envelope{
		{From: "a\r\nBcc: x@example.net", Rcpt: "b@example.org"},
		{From: "a@example.net", Rcpt: "b\x00@example.org"},
		{From: "a b@example.net", Rcpt: "b@example.org"},
		{From: "a@example.net", Rcpt: "\xff@example.org"},
		{From: "a@example.net", Rcpt: "b\u0085@example.org"},
	} {
		var b bytes.Buffer
		bad.Raw = []byte("x")
		if err := writeEnvelope(&b, bad); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := readHeader(&b); !errors.Is(err, errBadAddress) {
			t.Errorf("%q %q: %v, want errBadAddress", bad.From, bad.Rcpt, err)
		}
	}
	for _, good := range []Envelope{
		{From: "", Rcpt: "b@example.org"},
		{From: "jöran@exämple.example", Rcpt: "b@example.org"},
	} {
		var b bytes.Buffer
		good.Raw = []byte("x")
		_ = writeEnvelope(&b, good)
		if from, _, _, err := readHeader(&b); err != nil || from != good.From {
			t.Errorf("%q: %q %v", good.From, from, err)
		}
	}
}

// A bad envelope address gets a clear permanent answer, not a reset.
func TestBadEnvelopeAddressIsRefusedWith553(t *testing.T) {
	p := newPair(t, nil)
	_, err := p.client.Deliver(context.Background(), Target{Domain: recvDomain, Pin: p.srvPin, Addr: p.addr},
		Envelope{From: "relay@" + sendDomain, Rcpt: "x\x01@" + recvDomain, Raw: smimeMail})
	var rep Reply
	if !errors.As(err, &rep) || rep.Code != 553 || len(p.h.all()) != 0 {
		t.Fatalf("%v", err)
	}
}

// A connection that has many messages refused is closed, so a scanner that
// tries addresses or domains must make new handshakes, which are limited.
// A new connection from a real peer still works.
func TestManyRefusalsCloseTheConnection(t *testing.T) {
	p := newPair(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for i := 0; i < MaxRefusalsPerConn; i++ {
		err := p.sender.Send(ctx, "ceo@bank.example", "owner@"+recvDomain, smimeMail)
		var rej relay.Rejected
		if !errors.As(err, &rej) {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	p.client.mu.Lock()
	var qc *quic.Conn
	for _, c := range p.client.conns {
		qc = c
	}
	p.client.mu.Unlock()
	if qc == nil {
		t.Fatal("no connection")
	}
	select {
	case <-qc.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not closed")
	}
	if err := p.sender.Send(ctx, "relay@"+sendDomain, "owner@"+recvDomain, smimeMail); err != nil {
		t.Fatalf("after reconnecting: %v", err)
	}
}

func TestConnectionsPerSourceAreLimited(t *testing.T) {
	s := &Server{}
	a := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 1}
	other := &net.UDPAddr{IP: net.ParseIP("198.51.100.8"), Port: 1}
	var cancels []context.CancelFunc
	for i := 0; i < MaxConnsPerSource; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancels = append(cancels, cancel)
		if _, err := s.connContext(ctx, &quic.ClientInfo{RemoteAddr: a, AddrVerified: true}); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	if _, err := s.connContext(context.Background(), &quic.ClientInfo{RemoteAddr: a, AddrVerified: true}); err == nil {
		t.Fatal("connection over the limit taken")
	}
	if !s.verifySource(a) {
		t.Fatal("a busy source is not asked to verify its address")
	}
	if _, err := s.connContext(context.Background(), &quic.ClientInfo{RemoteAddr: other, AddrVerified: true}); err != nil {
		t.Fatalf("another source: %v", err)
	}
	cancels[0]()
	deadline := time.Now().Add(2 * time.Second)
	for s.openConns(a) != MaxConnsPerSource-1 {
		if time.Now().After(deadline) {
			t.Fatalf("open connections %d after one ended", s.openConns(a))
		}
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := s.connContext(ctx, &quic.ClientInfo{RemoteAddr: a, AddrVerified: true}); err != nil {
		t.Fatalf("after one ended: %v", err)
	}
	for _, c := range cancels {
		c()
	}
}

func TestHandshakesPerSourceAreLimitedOnlyForVerifiedAddresses(t *testing.T) {
	s := &Server{}
	a := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1}
	sameNet := &net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 1}
	try := func(addr net.Addr, verified bool) error {
		ctx, cancel := context.WithCancel(context.Background())
		_, err := s.connContext(ctx, &quic.ClientInfo{RemoteAddr: addr, AddrVerified: verified})
		cancel()
		for s.openConns(addr) != 0 {
			time.Sleep(time.Millisecond)
		}
		return err
	}
	for i := 0; i < 3*HandshakeBurst; i++ {
		if err := try(a, false); err != nil {
			t.Fatalf("unverified %d: %v", i, err)
		}
	}
	for i := 0; i < HandshakeBurst; i++ {
		if err := try(a, true); err != nil {
			t.Fatalf("verified %d: %v", i, err)
		}
	}
	if err := try(sameNet, true); err == nil {
		t.Fatal("another address in the same /64 is not counted with it")
	}
	s2 := &Server{}
	retried := false
	for i := 0; i < RetryBurst+1; i++ {
		retried = s2.verifySource(a)
	}
	if !retried {
		t.Fatalf("no Retry after %d handshakes", RetryBurst+1)
	}
}

func TestAHugeHeaderBlockIsRefusedBeforeTheRelay(t *testing.T) {
	p := newPair(t, nil)
	raw := []byte(strings.Repeat("X-Junk: a\r\n", 200000) + "\r\nbody\r\n")
	err := p.sender.Send(context.Background(), "relay@"+sendDomain, "owner@"+recvDomain, raw)
	var rej relay.Rejected
	if !errors.As(err, &rej) || len(p.h.all()) != 0 {
		t.Fatalf("%v", err)
	}
}
