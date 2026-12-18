package directsend

import (
	"bytes"
	"errors"
	"net/textproto"
	"strings"
	"testing"
)

// The direct path folds a long header line before it signs, and refuses
// one it cannot fold with a final 5.6.0, before any MX lookup.
func TestLongHeaderLinesBeforeSigning(t *testing.T) {
	s := &Sender{}
	refs := strings.TrimSpace(strings.Repeat("<"+strings.Repeat("r", 40)+"@customer.example> ", 30))
	data, err := s.prepare("reply+t@example.com", []byte("From: reply+t@example.com\r\nReferences: "+refs+"\r\n\r\nx\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range bytes.Split(data, []byte("\r\n")) {
		if len(l) > 998 {
			t.Fatalf("line of %d characters prepared", len(l))
		}
	}
	err = s.Send(t.Context(), "reply+t@example.com", "c@mail.example", []byte("From: reply+t@example.com\r\nX-Long: "+strings.Repeat("a", 1200)+"\r\n\r\nx\r\n"))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code < 500 || !strings.HasPrefix(te.Msg, "5.6.0") {
		t.Fatalf("got %v, want a 5xx 5.6.0 refusal", err)
	}
}
