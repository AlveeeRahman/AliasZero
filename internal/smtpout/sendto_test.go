package smtpout

import (
	"context"
	"strings"
	"testing"
	"time"
)

func sendMany(t *testing.T, refuse string, rcpts ...string) (*tlsServer, map[string]error, error) {
	t.Helper()
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.ext = []string{"8BITMIME"}
	srv.refuse = refuse
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	refused, err := r.SendTo(ctx, "reply+t@example.com", rcpts, []byte("Subject: x\r\n\r\nx\r\n"))
	return srv, refused, err
}

func TestOneTransactionForAllRecipients(t *testing.T) {
	srv, refused, err := sendMany(t, "bob@customer.example", "jane@customer.example", "bob@customer.example", "jörg@mail.example", "carol@partner.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(refused) != 2 || refused["bob@customer.example"] == nil || !strings.Contains(refused["jörg@mail.example"].Error(), "5.6.7") {
		t.Fatalf("refused %v", refused)
	}
	if got := strings.Join(srv.after(), " "); got != "EHLO MAIL RCPT RCPT RCPT DATA QUIT" {
		t.Fatalf("commands %s", got)
	}
}

func TestTheFirstRecipientMustBeTaken(t *testing.T) {
	srv, _, err := sendMany(t, "jane@customer.example", "jane@customer.example", "bob@customer.example")
	if err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("got %v", err)
	}
	for _, c := range srv.after() {
		if c == "DATA" {
			t.Fatal("sent with the customer refused")
		}
	}
}
