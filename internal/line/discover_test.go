package line

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A key that is not configured is taken when Discover says it is the one
// published for the sender's domain, and refused otherwise. The sender
// reaches a domain it has no Peers entry for through its own Discover.
func TestDiscoveredKey(t *testing.T) {
	p := newPair(t, func(s *Server, cli *Identity) {
		s.Peers = nil
		published := cli.Pin
		s.Discover = func(_ context.Context, domain, pin string) bool {
			return domain == sendDomain && pin == published
		}
	})
	p.sender.Peers = nil
	p.sender.Discover = func(_ context.Context, domain string) (Peer, bool) {
		if domain != recvDomain {
			return Peer{}, false
		}
		return Peer{Domain: domain, Pin: p.srvPin, Addr: p.addr}, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := p.sender.Send(ctx, "a@"+sendDomain, "b@"+recvDomain, pgpMail); err != nil {
		t.Fatal(err)
	}
	if p.smtp.n() != 0 {
		t.Fatal("discovered peer went by SMTP")
	}
	msgs := p.h.all()
	if len(msgs) != 1 || !strings.HasPrefix(string(msgs[0].raw),
		"Authentication-Results: "+recvDomain+"; none (AliasZero Line, published key of "+sendDomain+")\r\n") {
		t.Fatalf("got %d messages: %q", len(msgs), msgs)
	}

	// The same key sending for a domain that did not publish it is refused
	// before the receiving relay sees the message. That is a fallback to
	// SMTP, not a bounce: the receiver may just have failed to look the
	// key up, and a bounce would lose the mail.
	if err := p.sender.Send(ctx, "a@other.example", "b@"+recvDomain, pgpMail); err != nil {
		t.Fatalf("other sender domain: %v", err)
	}
	if p.smtp.n() != 1 || len(p.h.all()) != 1 {
		t.Fatalf("other sender domain: smtp %d, delivered over Line %d", p.smtp.n(), len(p.h.all()))
	}
	if st := p.sender.Stats.Snapshot().Peers[recvDomain]; st.Fallbacks[ReasonHandshake] != 1 || st.Failed != 0 {
		t.Fatalf("other sender domain: %+v", st)
	}
	// Mail to a domain Discover knows nothing about goes by SMTP.
	if err := p.sender.Send(ctx, "a@"+sendDomain, "x@nowhere.example", pgpMail); err != nil || p.smtp.n() != 2 {
		t.Fatalf("unknown domain: %v, smtp %d", err, p.smtp.n())
	}
}

// Without Discover, a key that is not configured can't connect, so the
// message goes by SMTP.
func TestUnknownKeyWithoutDiscover(t *testing.T) {
	p := newPair(t, func(s *Server, _ *Identity) { s.Peers = nil })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.sender.Send(ctx, "a@"+sendDomain, "b@"+recvDomain, pgpMail); err != nil {
		t.Fatalf("fallback send: %v", err)
	}
	if p.smtp.n() != 1 || len(p.h.all()) != 0 {
		t.Fatalf("unknown key was not refused: smtp %d, delivered %d", p.smtp.n(), len(p.h.all()))
	}
}
