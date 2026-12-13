package smtpout

import (
	"bytes"
	"context"
	"errors"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func sendTo(t *testing.T, ext []string, from, rcpt string, raw []byte) (*tlsServer, error) {
	t.Helper()
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.ext = ext
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv, r.Send(ctx, from, rcpt, raw)
}

const eightBitMail = "MIME-Version: 1.0\r\nSubject: x\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\ncaf\xc3\xa9\r\n"

func TestEightBitBodyIsReencodedForA7BitServer(t *testing.T) {
	srv, err := sendTo(t, nil, "reply+t@example.com", "c@mail.example", []byte(eightBitMail))
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	data := srv.data
	srv.mu.Unlock()
	for _, c := range data {
		if c >= 0x80 {
			t.Fatalf("8-bit byte sent to a 7-bit server:\n%s", data)
		}
	}
	if !bytes.Contains(data, []byte("caf=C3=A9")) || !bytes.Contains(data, []byte("Content-Transfer-Encoding: quoted-printable")) {
		t.Fatalf("not quoted-printable:\n%s", data)
	}
}

func TestEightBitBodyIsKeptFor8BITMIME(t *testing.T) {
	srv, err := sendTo(t, []string{"8BITMIME"}, "reply+t@example.com", "c@mail.example", []byte(eightBitMail))
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if !bytes.Contains(srv.data, []byte("caf\xc3\xa9")) {
		t.Fatalf("changed for an 8BITMIME server:\n%s", srv.data)
	}
	if !strings.Contains(strings.Join(srv.lines, "\n"), "BODY=8BITMIME") {
		t.Fatalf("no BODY=8BITMIME: %q", srv.lines)
	}
}

func TestNonASCIIAddressNeedsSMTPUTF8(t *testing.T) {
	srv, err := sendTo(t, []string{"8BITMIME"}, "reply+t@example.com", "jörg@mail.example", []byte("Subject: x\r\n\r\nx\r\n"))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 553 || !strings.HasPrefix(te.Msg, "5.6.7 ") {
		t.Fatalf("got %v", err)
	}
	for _, c := range srv.after() {
		if c == "MAIL" {
			t.Fatal("MAIL sent before the refusal")
		}
	}
	srv2, err := sendTo(t, []string{"8BITMIME", "SMTPUTF8"}, "reply+t@example.com", "jörg@mail.example", []byte("Subject: x\r\n\r\nx\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv2.mu.Lock()
	defer srv2.mu.Unlock()
	if !strings.Contains(strings.Join(srv2.lines, "\n"), "SMTPUTF8") {
		t.Fatalf("MAIL without SMTPUTF8: %q", srv2.lines)
	}
}
