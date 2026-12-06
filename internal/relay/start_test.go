package relay

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestStartAddressRoundTrip(t *testing.T) {
	got := StartAddress("reply+", "example.com", "Dana <D.Sample@Acme-Nord.de.example>")
	if got != "reply+new.d.sample=acme-nord.de.example@example.com" {
		t.Fatalf("StartAddress %q", got)
	}
	local := strings.TrimSuffix(strings.TrimPrefix(got, "reply+"+StartMarker), "@example.com")
	if addr, ok := parseStart(local); !ok || addr != "d.sample@acme-nord.de.example" {
		t.Fatalf("parseStart %q %v", addr, ok)
	}
	for _, bad := range []string{"", "=", "jane=", "=example.com", "jane=localhost", "ja ne=example.com"} {
		if _, ok := parseStart(bad); ok {
			t.Errorf("parseStart(%q) accepted", bad)
		}
	}
	if StartAddress("reply+", "example.com", "not an address") != "" {
		t.Fatal("StartAddress accepted a non-address")
	}
}

// ownerStartMail is the owner answering, from the personal mailbox, someone
// who wrote straight to it, with the To field changed to the start address.
func ownerStartMail(to string) string {
	return crlf(`From: Owner Name <owner@gmail.example>
To: Dan <` + to + `>
Subject: Re: Permitted free submission route
Date: Mon, 30 Nov 2026 08:00:00 +0000
Message-ID: <CAstart1@mail.gmail.example>
In-Reply-To: <d1@dan.example>
References: <d0@dan.example> <CAold@mail.gmail.example> <d1@dan.example>
X-Mailer: Personal Mail App
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Yes, the free route is fine.

On Sun, Dan <dan@dan.example> wrote to owner@gmail.example:
> Can I list it?
`)
}

func TestOwnerStartGoesOutAsSupportAndHidesTheOwner(t *testing.T) {
	f := newFixture(t)
	to := StartAddress("reply+", "example.com", "dan@dan.example")
	res, err := f.relay.Handle(context.Background(), envFrom, to, f.sign(t, ownerStartMail(to)))
	if err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
	s := f.sender.out[len(f.sender.out)-1]
	if s.rcpt != "dan@dan.example" || s.from != "support@example.com" {
		t.Fatalf("envelope %s -> %s", s.from, s.rcpt)
	}
	m := header(t, s.raw)
	if got := m.Header.Get("From"); got != `"Example Support" <support@example.com>` {
		t.Fatalf("From %q", got)
	}
	if m.Header.Get("In-Reply-To") != "<d1@dan.example>" || m.Header.Get("References") != "<d0@dan.example> <d1@dan.example>" {
		t.Fatalf("threading %q %q", m.Header.Get("In-Reply-To"), m.Header.Get("References"))
	}
	for _, leak := range []string{"owner@gmail.example", "Owner Name", "gmail.example", "X-Mailer", "reply+"} {
		if bytes.Contains(s.raw, []byte(leak)) {
			t.Fatalf("message leaks %q:\n%s", leak, s.raw)
		}
	}
	if !bytes.Contains(s.raw, []byte("Yes, the free route is fine.")) {
		t.Fatal("body lost")
	}

	// Dan answers support@. It reaches the owner from a reply address of the
	// same conversation, so the owner's plain Reply goes through the relay.
	outID := m.Header.Get("Message-Id")
	follow := crlf(`From: Dan <dan@dan.example>
To: support@example.com
Subject: Re: Permitted free submission route
Date: Mon, 30 Nov 2026 09:00:00 +0000
Message-ID: <d2@dan.example>
In-Reply-To: ` + outID + `
References: ` + outID + `
Content-Type: text/plain

Thanks.
`)
	if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(follow)); err != nil {
		t.Fatal(err)
	}
	fwd := header(t, f.sender.out[len(f.sender.out)-1].raw)
	if !replyAddr.MatchString(fwd.Header.Get("From")) || !replyAddr.MatchString(fwd.Header.Get("Reply-To")) {
		t.Fatalf("follow-up From %q Reply-To %q", fwd.Header.Get("From"), fwd.Header.Get("Reply-To"))
	}
}

func TestOwnerStartIsOnlyForTheOwner(t *testing.T) {
	f := newFixture(t)
	to := StartAddress("reply+", "example.com", "dan@dan.example")
	cases := map[string][]byte{
		"no signature":  []byte(ownerStartMail(to)),
		"stranger":      f.sign(t, strings.Replace(ownerStartMail(to), "owner@gmail.example>", "mallory@gmail.example>", 1)),
		"own domain":    f.sign(t, ownerStartMail("reply+new.support=example.com@example.com")),
		"own mailbox":   f.sign(t, ownerStartMail("reply+new.owner=gmail.example@example.com")),
		"other address": f.sign(t, strings.Replace(ownerStartMail(to), "To: Dan <"+to+">", "To: Dan <"+StartAddress("reply+", "example.com", "eve@evil.example")+">", 1)),
	}
	for name, raw := range cases {
		rcpt := to
		switch name {
		case "own domain":
			rcpt = "reply+new.support=example.com@example.com"
		case "own mailbox":
			rcpt = "reply+new.owner=gmail.example@example.com"
		}
		n := len(f.sender.out)
		_, err := f.relay.Handle(context.Background(), envFrom, rcpt, raw)
		var rej Rejected
		if !errors.As(err, &rej) {
			t.Errorf("%s: want rejection, got %v", name, err)
		}
		if len(f.sender.out) != n {
			t.Errorf("%s: a message was sent", name)
		}
	}
}

// The owner presses plain Reply on a forward. The address the mail app fills
// in is the forward's Reply-To, or its From for an app that ignores Reply-To.
// Either way the reply reaches the customer from support, with the owner's
// address in no header and nowhere in the text.
func TestPlainReplyToAForwardNeverReachesTheCustomerFromTheOwner(t *testing.T) {
	for _, field := range []string{"Reply-To", "From"} {
		f := newFixture(t)
		f.forward(t)
		fwd := header(t, f.sender.out[len(f.sender.out)-1].raw)
		token := replyAddr.FindStringSubmatch(fwd.Header.Get(field))[1]
		res, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, ownerReply(token)))
		if err != nil || res != Replied {
			t.Fatalf("%s: got %v %v", field, res, err)
		}
		s := f.sender.out[len(f.sender.out)-1]
		if s.from != "support@example.com" || s.rcpt != "jane@customer.example" {
			t.Fatalf("%s: envelope %s -> %s", field, s.from, s.rcpt)
		}
		if bytes.Contains(s.raw, []byte("owner@gmail.example")) || bytes.Contains(s.raw, []byte("Owner Name")) {
			t.Fatalf("%s: owner leaks:\n%s", field, s.raw)
		}
	}
}
