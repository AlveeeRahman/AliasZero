package relay

import (
	"context"
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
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

// A domain and an address added to the database while the relay runs take
// mail from the next message on, without a new relay, and a removed one
// stops at once.
func TestTheDirectoryChangesWithoutARestart(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	ctx := context.Background()
	st := f.relay.store
	rcpt := "help@second.example"
	if _, err := f.relay.Handle(ctx, envFrom, rcpt, customerTo(rcpt)); !isRejected(err) {
		t.Fatalf("an unknown domain took mail: %v", err)
	}
	if _, err := st.AddDomain(ctx, "second.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(ctx, envFrom, rcpt, customerTo(rcpt)); !isRejected(err) {
		t.Fatalf("a domain with no support address took mail: %v", err)
	}
	if _, err := st.PutSupportAddress(ctx, store.SupportAddress{Addr: rcpt, Name: "Second Help"}); err != nil {
		t.Fatal(err)
	}
	if res, err := f.relay.Handle(ctx, envFrom, rcpt, customerTo(rcpt)); err != nil || res != Forwarded {
		t.Fatalf("forward: %v %v", res, err)
	}
	out := f.sender.out[len(f.sender.out)-1]
	fw := header(t, out.raw)
	m := secondReply.FindStringSubmatch(fw.Header.Get("Reply-To"))
	if out.rcpt != supportOwner || m == nil {
		t.Fatalf("forward went to %s, Reply-To %q", out.rcpt, fw.Header.Get("Reply-To"))
	}
	reply := strings.ReplaceAll(ownerReply(m[1]), "owner@gmail.example", supportOwner)
	reply = strings.Replace(reply, "@example.com>", "@second.example>", 1)
	if res, err := f.relay.Handle(ctx, envFrom, "reply+"+m[1]+"@second.example", signNoTime(t, f, reply, protonKeys)); err != nil || res != Replied {
		t.Fatalf("reply: %v %v", res, err)
	}
	if s := f.sender.out[len(f.sender.out)-1]; s.from != rcpt || !strings.Contains(header(t, s.raw).Header.Get("From"), "Second Help") {
		t.Fatalf("the reply went out as %s, From %q", s.from, header(t, s.raw).Header.Get("From"))
	}

	// Its own mailbox, set later, takes the next mail.
	if _, err := st.PutSupportAddress(ctx, store.SupportAddress{Addr: rcpt, Name: "Second Help", Owners: []string{founderOwner}}); err != nil {
		t.Fatal(err)
	}
	again := []byte(crlf(strings.Replace(strings.Replace(customerMail, "To: support@example.com", "To: "+rcpt, 1), "<c1@", "<c9@", 1)))
	if res, err := f.relay.Handle(ctx, envFrom, rcpt, again); err != nil || res != Forwarded {
		t.Fatalf("forward after the change: %v %v", res, err)
	}
	if to := f.sender.out[len(f.sender.out)-1].rcpt; to != founderOwner {
		t.Fatalf("after the change the mail went to %s", to)
	}

	if _, err := st.RemoveSupportAddress(ctx, rcpt); err != nil {
		t.Fatal(err)
	}
	if _, err := f.relay.Handle(ctx, envFrom, rcpt, customerTo(rcpt)); !isRejected(err) {
		t.Fatalf("a removed address took mail: %v", err)
	}
	if got := f.relay.Domains(ctx); len(got) != 2 || got[1] != "second.example" {
		t.Fatalf("Domains: %v", got)
	}
}

// A database entry never replaces the settings file's own.
func TestTheSettingsFileWinsOverTheDirectory(t *testing.T) {
	f, _ := newInboxFixture(t, true)
	ctx := context.Background()
	if _, err := f.relay.store.PutSupportAddress(ctx, store.SupportAddress{Addr: "founder@example.com", Name: "Not Founder", Owners: []string{supportOwner}}); err != nil {
		t.Fatal(err)
	}
	if _, to := forwardTo(t, f, "founder@example.com", customerTo("founder@example.com")); to != founderOwner {
		t.Fatalf("founder@ mail went to %s", to)
	}
	if n := len(f.relay.SupportAddresses(ctx)); n != 2 {
		t.Fatalf("%d support addresses, want the 2 from the settings", n)
	}
}
