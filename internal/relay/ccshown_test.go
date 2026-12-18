package relay

import (
	"fmt"
	"mime"
	"strings"
	"testing"
)

// The others an owner's reply will reach are named in the forward's From,
// the one line every mail program shows, not only in a hidden header. RFC
// 5322 section 3.6.3: the recipients of a reply should be visible to the
// person who writes it.
func TestForwardShowsWhoTheReplyAlsoReaches(t *testing.T) {
	f := ccFixture(t, true)
	f.forwardRaw(t, dmarcPass+groupMail)
	from := shownFrom(t, f)
	if !strings.Contains(from, "replies also go to bob@customer.example and carol@partner.example") {
		t.Fatalf("From %q", from)
	}

	var cc []string
	for i := 0; i < 6; i++ {
		cc = append(cc, fmt.Sprintf("p%d@team.example", i))
	}
	f = ccFixture(t, true)
	mail := strings.Replace(groupMail, "Cc: Carol <carol@partner.example>, owner@gmail.example, sales@example.com, jane@customer.example", "Cc: "+strings.Join(cc, ", "), 1)
	f.forwardRaw(t, dmarcPass+mail)
	if from := shownFrom(t, f); !strings.Contains(from, "replies also go to bob@customer.example, p0@team.example, p1@team.example and 4 more") {
		t.Fatalf("From %q", from)
	}

	// With nobody else on the thread the From stays as it was.
	f = ccFixture(t, false)
	f.forwardRaw(t, dmarcPass+groupMail)
	if from := shownFrom(t, f); strings.Contains(from, "also go to") {
		t.Fatalf("From %q", from)
	}
}

func shownFrom(t *testing.T, f *fixture) string {
	t.Helper()
	v := header(t, f.sender.out[len(f.sender.out)-1].raw).Header.Get("From")
	if dec, err := new(mime.WordDecoder).DecodeHeader(v); err == nil {
		v = dec
	}
	return strings.Join(strings.Fields(v), " ")
}
