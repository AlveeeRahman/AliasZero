package smtpout

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeServer greets, reads one command, sends it on got and answers with
// answer, then reads until the client goes. An empty answer stalls.
func fakeServer(t *testing.T, answer string) (port string, got chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		c.Write([]byte("220 test ESMTP\r\n"))
		line, _ := r.ReadString('\n')
		got <- strings.TrimSpace(line)
		if answer != "" {
			c.Write([]byte(answer))
		}
		for {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
		}
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port, got
}

// RFC 5321 section 4.1.4: the client gives its own name in EHLO. net/smtp
// says "localhost" unless told otherwise.
func TestEHLONamesTheRelaysDomain(t *testing.T) {
	for _, c := range []struct{ hello, want string }{
		{"example.com", "EHLO example.com"},
		{"", "EHLO example.org"}, // the sender's domain
	} {
		port, got := fakeServer(t, "250-test\r\n250 8BITMIME\r\n") // no STARTTLS offered
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := Relay{Host: "127.0.0.1", Port: port, HelloName: c.hello}.Send(ctx, "support@example.org", "x@customer.example", []byte("Subject: x\r\n\r\nx\r\n"))
		cancel()
		if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
			t.Fatalf("expected the STARTTLS refusal, got %v", err)
		}
		if ehlo := <-got; ehlo != c.want {
			t.Fatalf("client greeted with %q, want %q", ehlo, c.want)
		}
	}
}

// Each command has its own deadline, so a server that stops answering does
// not hold the send until the caller's whole time is used up.
func TestAStalledServerTimesOutPerCommand(t *testing.T) {
	old := commandTimeout
	commandTimeout = 200 * time.Millisecond
	t.Cleanup(func() { commandTimeout = old })
	port, _ := fakeServer(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	err := Relay{Host: "127.0.0.1", Port: port, HelloName: "example.com"}.Send(ctx, "support@example.com", "x@customer.example", []byte("Subject: x\r\n\r\nx\r\n"))
	if err == nil {
		t.Fatal("a stalled server gave no error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the send waited %v for a stalled server", d)
	}
}

// A 5xx before any message is offered marks the sending service, not the
// message, so callers can keep the mail instead of bouncing it.
func TestARefusalBeforeTheMessageIsASetupError(t *testing.T) {
	port, _ := fakeServer(t, "554 5.7.1 relay access denied\r\n")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := Relay{Host: "127.0.0.1", Port: port, HelloName: "example.com"}.Send(ctx, "support@example.org", "x@customer.example", []byte("Subject: x\r\n\r\nx\r\n"))
	var se SetupError
	if !errors.As(err, &se) || !se.SendingServiceFault() {
		t.Fatalf("got %v, want a SetupError", err)
	}
}
