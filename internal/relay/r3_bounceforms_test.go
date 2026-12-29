package relay

import (
	"context"
	"strings"
	"testing"
)

// Bounce forms other than RFC 3464 that real servers send: qmail's text
// bounce (QSBMF), multipart/report without its report-type, and an
// Exchange-style multipart/mixed that holds a message/delivery-status part.
func bounceMail(form, to, origID string) []byte {
	head := "From: MAILER-DAEMON@mx.customer.example\nTo: support@example.com\nSubject: failure notice\nDate: Mon, 30 Nov 2026 10:00:00 +0000\nMessage-ID: <b-" + form + "@mx.customer.example>\nMIME-Version: 1.0\n"
	orig := "From: Example Support <support@example.com>\nTo: " + to + "\nSubject: Re: Question\nMessage-ID: " + origID + "\n\nhi\n"
	status := "Content-Type: message/delivery-status\n\nReporting-MTA: dns; mx.customer.example\n\nFinal-Recipient: rfc822; " + to + "\nAction: failed\nStatus: 5.1.1\n\n"
	switch form {
	case "qmail":
		return []byte(crlf(head + "Content-Type: text/plain\n\nHi. This is the qmail-send program at mx.customer.example.\nI'm afraid I wasn't able to deliver your message to the following addresses.\nThis is a permanent error; I've given up. Sorry it didn't work out.\n\n<" + to + ">:\nSorry, no mailbox here by that name. (#5.1.1)\n\n--- Below this line is a copy of the message.\n\n" + orig))
	case "report-no-type":
		return []byte(crlf(head + "Content-Type: multipart/report; boundary=\"b\"\n\n--b\nContent-Type: text/plain\n\nfailed\n--b\n" + status + "--b\nContent-Type: message/rfc822\n\n" + orig + "--b--\n"))
	default: // mixed
		return []byte(crlf(head + "Content-Type: multipart/mixed; boundary=\"b\"\n\n--b\nContent-Type: text/plain\n\nDelivery has failed to these recipients: " + to + "\n--b\n" + status + "--b\nContent-Type: message/rfc822\n\n" + orig + "--b--\n"))
	}
}

// r2-mail N5: such a bounce of an owner's reply reaches the owner, both at
// the support address and at the conversation's bounce address, and is
// never answered.
func TestR3OtherBounceFormsOfAnOwnerReplyReachTheOwner(t *testing.T) {
	for _, bounceAddr := range []bool{false, true} {
		for _, form := range []string{"qmail", "report-no-type", "mixed"} {
			f := newFixture(t)
			f.relay.cfg.BounceAddress = bounceAddr
			token := f.forward(t)
			if _, err := f.reply(t, token, f.sign(t, ownerReply(token))); err != nil {
				t.Fatal(err)
			}
			out := f.sender.out[len(f.sender.out)-1]
			origID := header(t, out.raw).Header.Get("Message-Id")
			rcpt := "support@example.com"
			if bounceAddr {
				rcpt = out.from
			}
			before := len(f.sender.out)
			if _, err := f.relay.Handle(context.Background(), "", rcpt, bounceMail(form, "jane@customer.example", origID)); err != nil {
				t.Errorf("%s at %s: %v", form, rcpt, err)
				continue
			}
			if len(f.sender.out) != before+1 {
				t.Errorf("%s at %s: the bounce did not reach the owner (%d sent)", form, rcpt, len(f.sender.out)-before)
				continue
			}
			note := f.sender.out[before]
			if note.rcpt != f.relay.cfg.ForwardTo || (bounceAddr && note.from != "") || !strings.Contains(noteText(t, note.raw), "was not delivered") {
				t.Errorf("%s: note %q -> %q, want a not-delivered note to the owner", form, note.from, note.rcpt)
			}
		}
	}
}

// A mail in one of these forms that is about no mail the relay sent is not
// passed on, and nothing is sent back.
func TestR3OtherBounceFormsAboutNothingSendNothing(t *testing.T) {
	f := newFixture(t)
	for _, form := range []string{"qmail", "report-no-type", "mixed"} {
		before := len(f.sender.out)
		_, _ = f.relay.Handle(context.Background(), "", "support@example.com", bounceMail(form, "jane@customer.example", "<nothing@example.com>"))
		if len(f.sender.out) != before {
			t.Errorf("%s: %d mails sent for a bounce about nothing", form, len(f.sender.out)-before)
		}
	}
}
