package smtpout

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// RFC 3207 section 4.2 and "NO STARTTLS" (Poddebniak et al., USENIX
// Security 2021): a server, or a man in the middle, that sends more after
// its 220 to STARTTLS has put plain-text bytes where the TLS answers will
// be read. The client must stop there: no TLS on top of those bytes and
// nothing more in plain text.
func TestStopsWhenDataFollowsTheSTARTTLSReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	after := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			after <- "accept: " + err.Error()
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		c.Write([]byte("220 test ESMTP\r\n"))
		r.ReadString('\n') // EHLO
		c.Write([]byte("250-test\r\n250 STARTTLS\r\n"))
		line, _ := r.ReadString('\n')
		if strings.TrimSpace(line) != "STARTTLS" {
			after <- "expected STARTTLS, got " + line
			return
		}
		// The 220 and the injected line go in one write.
		c.Write([]byte("220 go ahead\r\n250 injected\r\n"))
		// Whatever the client sends from here on, until it closes or a
		// second passes, is what it sent after STARTTLS.
		c.SetReadDeadline(time.Now().Add(time.Second))
		var sent []byte
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			sent = append(sent, buf[:n]...)
			if err != nil {
				break
			}
		}
		after <- string(sent)
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = Relay{Host: "127.0.0.1", Port: port, HelloName: "example.com"}.Send(ctx, "support@example.org", "x@customer.example", []byte("Subject: x\r\n\r\nx\r\n"))
	if err == nil {
		t.Fatal("the client went on after data followed the STARTTLS reply")
	}
	if sent := <-after; sent != "" {
		t.Fatalf("the client sent %d bytes after STARTTLS (%.20q...), want nothing", len(sent), sent)
	}
	if !strings.Contains(err.Error(), "after its STARTTLS reply") {
		t.Fatalf("got %v, want the injected-data error", err)
	}
}
