package smtpout

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

// recordingTLS is an implicit-TLS SMTP server that keeps the message it was
// given and answers MAIL FROM with mailAnswer ("250 ok" when empty).
func recordingTLS(t *testing.T, mailAnswer string, got *[]byte) Relay {
	t.Helper()
	return implicitTLS(t, func(c net.Conn) {
		tp := textproto.NewConn(c)
		_ = tp.PrintfLine("220 example.com ready")
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(strings.ToUpper(line), "MAIL") && mailAnswer != "":
				_ = tp.PrintfLine("%s", mailAnswer)
			case line == "DATA":
				_ = tp.PrintfLine("354 go on")
				b, err := tp.ReadDotBytes()
				if err != nil {
					return
				}
				*got = b
				_ = tp.PrintfLine("250 Ok: queued as AbCdEf0123456789")
			case strings.ToUpper(line) == "QUIT":
				_ = tp.PrintfLine("221 bye")
				return
			default:
				_ = tp.PrintfLine("250 ok")
			}
		}
	})
}

const idMail = "Message-ID: <abc123@example.com>\r\nSubject: x\r\n\r\nhi\r\n"

func send(t *testing.T, r Relay, raw string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.Send(ctx, "reply+t@example.com", "c@mail.example", []byte(raw))
}

// Without Headers the message goes out byte for byte as before, which is
// what Amazon SES, Resend and every service internal/provider doesn't know
// get.
func TestNoHeadersLeavesTheMessageAsItIs(t *testing.T) {
	var got []byte
	r := recordingTLS(t, "", &got)
	if err := send(t, r, idMail); err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.ReplaceAll(idMail, "\r\n", "\n") {
		t.Fatalf("message changed:\n%q", got)
	}
}

// Headers go in front of the message's own, and get the Message-ID.
func TestHeadersGoInFrontOfTheMessage(t *testing.T) {
	var got []byte
	var seen string
	r := recordingTLS(t, "", &got)
	r.Headers = func(id string) string {
		seen = id
		return "X-PM-KeepID: true\r\nX-PM-Metadata-aliaszero-msgid: abc123@example.com\r\n"
	}
	if err := send(t, r, idMail); err != nil {
		t.Fatal(err)
	}
	if seen != "<abc123@example.com>" {
		t.Fatalf("Headers got %q", seen)
	}
	want := "X-PM-KeepID: true\nX-PM-Metadata-aliaszero-msgid: abc123@example.com\n" + strings.ReplaceAll(idMail, "\r\n", "\n")
	if string(got) != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	if !bytes.Contains(got, []byte("\nMessage-ID: <abc123@example.com>\n")) {
		t.Fatal("the message's own header was lost")
	}
}

func TestHeaderValueUnfoldsAndIgnoresTheBody(t *testing.T) {
	raw := []byte("Subject: a\r\nMessage-Id:\r\n <x@y.example>\r\n\r\nMessage-ID: <body@y.example>\r\n")
	if v := headerValue(raw, "Message-ID"); v != "<x@y.example>" {
		t.Fatalf("got %q", v)
	}
	if v := headerValue([]byte("Subject: a\r\n\r\nMessage-ID: <b@y.example>\r\n"), "Message-ID"); v != "" {
		t.Fatalf("a Message-ID in the body was read: %q", v)
	}
}

// SMTP2GO gives TLS from the start on 8465 and 443 as well as 465. With
// TLSFromStart the client starts TLS at once on such a port, and without it
// it waits for a plain greeting.
func TestTLSFromStartAddsPorts(t *testing.T) {
	short := func(r Relay) error {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		return r.Send(ctx, "reply+t@example.com", "c@mail.example", []byte(idMail))
	}
	// A plain SMTP server: with TLSFromStart the client's first bytes are
	// a TLS handshake, which fails on the plain greeting.
	port, _ := fakeServer(t, "250 ok")
	plain := Relay{Host: "127.0.0.1", Port: port, HelloName: "relay.example", TLSFromStart: func(p string) bool { return p == port }}
	if err := short(plain); !errors.As(err, new(TLSError)) {
		t.Fatalf("TLS from the start on a plain server: want a TLSError, got %v", err)
	}
	// A server that starts TLS at once: without TLSFromStart the client
	// waits for a plain greeting that never comes, and makes no handshake.
	var got []byte
	r := recordingTLS(t, "", &got)
	r.Port = "8465"
	err := short(r)
	var ne net.Error
	if err == nil || errors.As(err, new(TLSError)) || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("8465 without TLSFromStart: want a timeout waiting for the greeting, got %v", err)
	}
	r = recordingTLS(t, "", &got)
	r.Port = "8465"
	r.TLSFromStart = func(p string) bool { return p == "8465" }
	if err := send(t, r, idMail); err != nil {
		t.Fatal(err)
	}
}

// A used-up allowance that a service gives as a 552 to MAIL FROM is the
// account's fault, not the message's size, when AccountFault says so.
func TestA552AccountFaultToMailFromIsASetupError(t *testing.T) {
	var got []byte
	r := recordingTLS(t, "552 Your monthly email allowance is exhausted", &got)
	r.AccountFault = func(te *textproto.Error) bool { return strings.Contains(te.Msg, "allowance") }
	err := send(t, r, idMail)
	if !errors.As(err, new(SetupError)) {
		t.Fatalf("want a SetupError, got %v", err)
	}
}
