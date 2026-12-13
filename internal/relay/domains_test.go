package relay

import (
	"context"
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"testing"
)

// newDomainsFixture is the shared-inbox relay of newInboxFixture with
// support@ moved to a second domain: founder@example.com and
// support@second.example on one install, both answered by both owners.
func newDomainsFixture(t *testing.T) *fixture {
	t.Helper()
	support, _ := newInboxFixture(t, false)
	a, _ := mail.ParseAddress("Example Support <support@second.example>")
	support.relay.cfg.Aliases[1] = a
	support.relay.cfg.MoreDomains = []string{"Second.Example"}
	return support
}

var secondReply = regexp.MustCompile(`reply\+([a-z2-7]{20})@second\.example`)

func TestEachDomainKeepsItsOwnReplyAddresses(t *testing.T) {
	f := newDomainsFixture(t)
	ctx := context.Background()
	raw := customerTo("support@second.example")
	if res, err := f.relay.Handle(ctx, envFrom, "support@second.example", raw); err != nil || res != Forwarded {
		t.Fatalf("forward: %v %v", res, err)
	}
	fw := header(t, f.sender.out[len(f.sender.out)-1].raw)
	m := secondReply.FindStringSubmatch(fw.Header.Get("Reply-To"))
	if m == nil || !strings.Contains(fw.Header.Get("From"), "@second.example") {
		t.Fatalf("From %q Reply-To %q", fw.Header.Get("From"), fw.Header.Get("Reply-To"))
	}
	token := m[1]

	reply := strings.ReplaceAll(ownerReply(token), "owner@gmail.example", supportOwner)
	reply = strings.Replace(reply, "@example.com>", "@second.example>", 1)
	res, err := f.relay.Handle(ctx, envFrom, "reply+"+token+"@second.example", signNoTime(t, f, reply, protonKeys))
	if err != nil || res != Replied {
		t.Fatalf("reply: %v %v", res, err)
	}
	out := f.sender.out[len(f.sender.out)-1]
	h := header(t, out.raw)
	if out.from != "support@second.example" || out.rcpt != "jane@customer.example" || !strings.HasSuffix(strings.TrimRight(h.Header.Get("Message-Id"), ">"), "@second.example") {
		t.Fatalf("reply %s -> %s, Message-ID %s", out.from, out.rcpt, h.Header.Get("Message-Id"))
	}
	other := strings.Replace(reply, "<CAowner1@", "<CAowner2@", 1)
	if _, err := f.relay.Handle(ctx, envFrom, "reply+"+token+"@example.com", signNoTime(t, f, strings.ReplaceAll(other, "@second.example>", "@example.com>"), protonKeys)); !isRejected(err) || !strings.Contains(err.Error(), "unknown or expired") {
		t.Fatalf("the token was taken on the other domain: %v", err)
	}
	head, _, _ := strings.Cut(strings.ReplaceAll(string(out.raw), "\r\n", "\n"), "\n\n")
	if strings.Contains(head, "@example.com") {
		t.Fatalf("the reply headers name the other domain:\n%s", head)
	}
}

func TestOnlyConfiguredDomainsTakeMail(t *testing.T) {
	f := newDomainsFixture(t)
	for _, rcpt := range []string{"support@example.com", "support@third.example", "founder@second.example"} {
		if _, err := f.relay.Handle(context.Background(), envFrom, rcpt, customerTo(rcpt)); !isRejected(err) {
			t.Errorf("%s: %v", rcpt, err)
		}
	}
	for addr, ours := range map[string]bool{"x@second.example": true, "x@SECOND.example": true, "x@example.com": true, "x@sub.second.example": false, "x@example.org": false} {
		if f.relay.isOurs(addr) != ours {
			t.Errorf("isOurs(%s) != %v", addr, ours)
		}
	}
}

func TestAStartGoesOutAsTheAddressOnItsOwnDomain(t *testing.T) {
	f := newDomainsFixture(t)
	for i, c := range []struct{ domain, from string }{{"second.example", "support@second.example"}, {"example.com", "founder@example.com"}} {
		start := StartAddress("reply+", c.domain, "dan@dan.example")
		raw := strings.ReplaceAll(ownerStartMail(start), "owner@gmail.example", supportOwner)
		raw = strings.Replace(raw, "<CAstart1@", "<CAstart"+string(rune('a'+i))+"@", 1)
		if res, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, raw, protonKeys)); err != nil || res != Replied {
			t.Fatalf("%s: %v %v", c.domain, res, err)
		}
		if s := f.sender.out[len(f.sender.out)-1]; s.from != c.from || s.rcpt != "dan@dan.example" {
			t.Fatalf("%s: %s -> %s", c.domain, s.from, s.rcpt)
		}
	}
}

func isRejected(err error) bool {
	var rej Rejected
	return errors.As(err, &rej)
}
