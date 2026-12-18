package smtpout

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"
)

// RFC 5321 section 4.5.3.1.6 and RFC 5322 section 2.1.1: no line on the
// wire passes 998 characters. A long References is folded before it goes.
func TestALongHeaderLineIsFoldedOnTheWire(t *testing.T) {
	refs := strings.TrimSpace(strings.Repeat("<"+strings.Repeat("r", 40)+"@customer.example> ", 30))
	raw := []byte("From: reply+t@example.com\r\nReferences: " + refs + "\r\nSubject: x\r\n\r\nx\r\n")
	srv, err := sendTo(t, []string{"8BITMIME"}, "reply+t@example.com", "c@mail.example", raw)
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for _, l := range bytes.Split(srv.data, []byte("\r\n")) {
		if len(l) > 998 {
			t.Fatalf("line of %d characters sent", len(l))
		}
	}
}

// A header line that cannot be folded is refused as final with 5.6.0,
// before the server is asked to take the mail.
func TestAnUnfoldableHeaderLineIsRefused(t *testing.T) {
	raw := []byte("From: reply+t@example.com\r\nX-Long: " + strings.Repeat("a", 1200) + "\r\n\r\nx\r\n")
	srv, err := sendTo(t, []string{"8BITMIME"}, "reply+t@example.com", "c@mail.example", raw)
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code < 500 || !strings.HasPrefix(te.Msg, "5.6.0") {
		t.Fatalf("got %v, want a 5xx 5.6.0 refusal", err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if strings.Contains(strings.Join(srv.lines, "\n"), "MAIL FROM") {
		t.Fatalf("MAIL FROM was sent: %q", srv.lines)
	}
}

// The unfoldable line is refused before any connection is opened, so no
// server is dialled, greeted or logged in to for a message none would take.
func TestAnUnfoldableHeaderLineIsRefusedWithoutConnecting(t *testing.T) {
	dialled := false
	r := Relay{Host: "localhost", Port: "587", Username: "u", Password: "p",
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialled = true
			return nil, errors.New("dial not expected")
		}}
	raw := []byte("From: reply+t@example.com\r\nX-Long: " + strings.Repeat("a", 1200) + "\r\n\r\nx\r\n")
	err := r.Send(context.Background(), "reply+t@example.com", "c@mail.example", raw)
	if !errors.Is(err, ErrLongHeader) {
		t.Fatalf("got %v, want ErrLongHeader", err)
	}
	if dialled {
		t.Fatal("a connection was opened")
	}
}
