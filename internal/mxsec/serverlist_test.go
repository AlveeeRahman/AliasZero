package mxsec

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// answerSOA answers every question with an empty reply with this rcode,
// AD set.
func answerSOA(t *testing.T, rcode dnsmessage.RCode) string {
	return answerWith(t, rcode, true)
}

func answerWith(t *testing.T, rcode dnsmessage.RCode, ad bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, AuthenticData: ad, RCode: rcode})
			b.StartQuestions()
			b.Question(q)
			if out, err := b.Finish(); err == nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestCheckerAsksTheNextResolver(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	dead := pc.LocalAddr().String()
	pc.Close()
	c := &Checker{Server: dead + "," + answerSOA(t, dnsmessage.RCodeServerFailure) + "," + answerSOA(t, dnsmessage.RCodeSuccess)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, err := c.query(ctx, "example.org", dnsmessage.TypeMX)
	if err != nil || !a.AD {
		t.Fatalf("third resolver: %+v %v", a, err)
	}
}

// SERVFAIL from a validating resolver, then an answer without AD from one
// that does not validate: the SERVFAIL stands.
func TestCheckerKeepsAServfail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := &Checker{Server: answerSOA(t, dnsmessage.RCodeServerFailure) + "," + answerWith(t, dnsmessage.RCodeSuccess, false)}
	if a, err := c.query(ctx, "example.org", dnsmessage.TypeMX); err == nil {
		t.Fatalf("SERVFAIL overruled by an answer without AD: %+v", a)
	}
	c = &Checker{Server: answerSOA(t, dnsmessage.RCodeServerFailure) + "," + answerWith(t, dnsmessage.RCodeSuccess, true)}
	if a, err := c.query(ctx, "example.org", dnsmessage.TypeMX); err != nil || !a.AD {
		t.Fatalf("SERVFAIL, then a validated answer: %+v %v", a, err)
	}
}
