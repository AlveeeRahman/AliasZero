package smtpout

import (
	"context"
	"errors"
	"net"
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
