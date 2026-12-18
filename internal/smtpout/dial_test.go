package smtpout

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// listenOnce answers one connection with a greeting and an EHLO answer
// without STARTTLS, and sends the client's address on from.
func listenOnce(t *testing.T) (port string, from chan string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	from = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		from <- c.RemoteAddr().(*net.TCPAddr).IP.String()
		c.Write([]byte("220 test ESMTP\r\n"))
		buf := make([]byte, 512)
		c.Read(buf)
		c.Write([]byte("250 test\r\n"))
		c.Read(buf)
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port, from
}

func sendOnce(r Relay) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return r.Send(ctx, "support@example.com", "x@customer.example", []byte("Subject: x\r\n\r\nx\r\n"))
}

// Direct delivery can be held to one IP family and leave from one source
// address, so each sending IP can have its own reverse DNS.
func TestDialKeepsToTheIPFamilyAndSourceAddress(t *testing.T) {
	port, from := listenOnce(t)
	err := sendOnce(Relay{Host: "127.0.0.1", Port: port, HelloName: "example.com", IPFamily: "ipv4", SourceIP: net.ParseIP("127.0.0.2")})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected to reach the server and be refused for STARTTLS, got %v", err)
	}
	if got := <-from; got != "127.0.0.2" {
		t.Fatalf("connection came from %s, want 127.0.0.2", got)
	}
	// IPv6 only never reaches an IPv4 address.
	err = sendOnce(Relay{Host: "127.0.0.1", Port: port, HelloName: "example.com", IPFamily: "ipv6"})
	if err == nil || !strings.Contains(err.Error(), "smtp dial") {
		t.Fatalf("an IPv6-only dial reached an IPv4 address: %v", err)
	}
}
