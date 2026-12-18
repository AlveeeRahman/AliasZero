package smtpout

import (
	"context"
	"testing"
	"time"
)

// Once the server answers 250 to the end of DATA it has taken the message
// (RFC 5321 section 6.1). A QUIT that then fails must not turn that into a
// failure, or the caller sends the message again.
func TestSentEvenWhenQuitFails(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.dropQuit = true
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := r.SendTo(ctx, "reply+t@example.com", []string{"jane@customer.example"}, []byte("Subject: x\r\n\r\nx\r\n")); err != nil {
		t.Fatalf("the server took the message, but SendTo failed: %v", err)
	}
}

func TestProbeIgnoresAFailedQuit(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.dropQuit = true
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := r.Probe(ctx); err != nil {
		t.Fatalf("TLS was up and checked, but Probe failed: %v", err)
	}
}
