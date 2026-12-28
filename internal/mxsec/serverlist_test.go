package mxsec

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// answerSOA answers every question with an empty NOERROR reply, AD set.
func answerSOA(t *testing.T, rcode dnsmessage.RCode) string {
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
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, AuthenticData: true, RCode: rcode})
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
