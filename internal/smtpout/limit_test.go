package smtpout

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

// A server that never ends its reply line, or sends reply lines without end,
// is cut off instead of filling memory.
func TestAnEndlessReplyIsCutOff(t *testing.T) {
	for name, greeting := range map[string]string{
		"one long line":  "220 " + strings.Repeat("a", 2*maxReplyLine),
		"too many lines": strings.Repeat("220-x\r\n", maxReply/7+10) + "220 ok\r\n",
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = c.Write([]byte(greeting))
			time.Sleep(2 * time.Second)
		}()
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		r := Relay{Host: "127.0.0.1", Port: port, HelloName: "relay.example"}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = r.Send(ctx, "a@relay.example", "b@mail.example", []byte("Subject: x\r\n\r\nhi\r\n"))
		cancel()
		ln.Close()
		if !errors.Is(err, ErrLongReply) {
			t.Fatalf("%s: want ErrLongReply, got %v", name, err)
		}
	}
}

// With PublicOnly the plain dialer refuses loopback, as direct delivery needs.
func TestPublicOnlyRefusesLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	r := Relay{Host: "127.0.0.1", Port: port, PublicOnly: true}
	err = r.Send(context.Background(), "a@relay.example", "b@mail.example", []byte("Subject: x\r\n\r\nhi\r\n"))
	if err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

// implicitTLS serves one session on port 465 style TLS from the start, with
// the reply script given, and returns a relay that reaches it.
func implicitTLS(t *testing.T, serve func(c net.Conn)) Relay {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	cfg := srv.TLS.Clone()
	srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		serve(c)
	}()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	addr := ln.Addr().String()
	return Relay{
		Host: "example.com", Port: "465", HelloName: "relay.example", RootCAs: roots,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
}

// Port 465 gets the same reply limit as STARTTLS, and still knows its
// session is TLS.
func TestImplicitTLSHasTheReplyLimit(t *testing.T) {
	r := implicitTLS(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220 " + strings.Repeat("a", 2*maxReplyLine)))
		time.Sleep(2 * time.Second)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Send(ctx, "a@relay.example", "b@mail.example", []byte("Subject: x\r\n\r\nhi\r\n")); !errors.Is(err, ErrLongReply) {
		t.Fatalf("want ErrLongReply on port 465, got %v", err)
	}

	r = implicitTLS(t, func(c net.Conn) {
		tp := textproto.NewConn(c)
		_ = tp.PrintfLine("220 example.com ready")
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				_ = tp.PrintfLine("250-example.com\r\n250 8BITMIME")
			case line == "DATA":
				_ = tp.PrintfLine("354 go on")
				if _, err := tp.ReadDotBytes(); err != nil {
					return
				}
				_ = tp.PrintfLine("250 queued")
			case line == "QUIT":
				_ = tp.PrintfLine("221 bye")
				return
			default:
				_ = tp.PrintfLine("250 ok")
			}
		}
	})
	if err := r.Send(ctx, "a@relay.example", "b@mail.example", []byte("Subject: x\r\n\r\nhi\r\n")); err != nil {
		t.Fatalf("a normal port 465 session must still work: %v", err)
	}
}

// Port 2465 starts with TLS as 465 does (docs.aws.amazon.com/ses/latest/dg/
// smtp-connect.html). An answer to the message that AccountFault knows as
// the account's comes back as a SetupError, and any other as the message's.
func TestAnAccountFaultAfterTheMessageIsASetupError(t *testing.T) {
	for answer, want := range map[string]bool{"554 Sending paused": true, "554 Bad attachment": false, "454 Sending paused": false} {
		r := implicitTLS(t, func(c net.Conn) {
			tp := textproto.NewConn(c)
			_ = tp.PrintfLine("220 example.com ready")
			for {
				line, err := tp.ReadLine()
				if err != nil {
					return
				}
				if line != "DATA" {
					_ = tp.PrintfLine("250 ok")
					continue
				}
				_ = tp.PrintfLine("354 go on")
				if _, err := tp.ReadDotBytes(); err != nil {
					return
				}
				_ = tp.PrintfLine("%s", answer)
			}
		})
		r.Port = "2465"
		r.AccountFault = func(te *textproto.Error) bool { return te.Msg == "Sending paused" }
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := r.Send(ctx, "a@relay.example", "b@mail.example", []byte("Subject: x\r\n\r\nhi\r\n"))
		cancel()
		var te *textproto.Error
		if !errors.As(err, &te) {
			t.Fatalf("%q: %v, want the server's answer", answer, err)
		}
		if got := errors.As(err, new(SetupError)); got != want {
			t.Errorf("%q: SetupError %v, want %v", answer, got, want)
		}
	}
}
