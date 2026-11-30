package relay

import (
	"strings"
	"testing"
)

func TestAnOwnerAutoReplyIsNotSentToTheCustomer(t *testing.T) {
	for _, v := range []string{"auto-replied", "Auto-Generated", "auto-replied; owner=x"} {
		f := newFixture(t)
		token := f.forward(t)
		sent := len(f.sender.out)
		raw := strings.Replace(ownerReply(token), "X-Mailer: Personal Mail App\r\n", "Auto-Submitted: "+v+"\r\n", 1)
		if res, err := f.reply(t, token, f.sign(t, raw)); err != nil || res != Dropped {
			t.Fatalf("%s: got %v %v", v, res, err)
		}
		if len(f.sender.out) != sent {
			t.Fatalf("%s: an automatic reply went out", v)
		}
	}
}

func TestAutoSubmittedNoStillGoesOut(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	raw := strings.Replace(ownerReply(token), "X-Mailer: Personal Mail App\r\n", "Auto-Submitted: no\r\n", 1)
	if res, err := f.reply(t, token, f.sign(t, raw)); err != nil || res != Replied {
		t.Fatalf("got %v %v", res, err)
	}
}
