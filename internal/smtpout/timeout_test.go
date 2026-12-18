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

// RFC 5321 section 4.5.3.2 gives each step of a client its own minimum
// timeout.
func TestTimeoutsFollowRFC5321(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want time.Duration
	}{
		{"initial 220, MAIL and RCPT (4.5.3.2.1 to 4.5.3.2.3)", commandTimeout, 5 * time.Minute},
		{"DATA initiation (4.5.3.2.4)", dataInitTimeout, 2 * time.Minute},
		{"data block (4.5.3.2.5)", dataBlockTimeout, 3 * time.Minute},
		{"DATA termination (4.5.3.2.6)", dataTimeout, 10 * time.Minute},
	} {
		if c.got != c.want {
			t.Errorf("%s: %v, want %v", c.name, c.got, c.want)
		}
	}
}

func scaledTimeouts(t *testing.T, cmd, block, done time.Duration) {
	t.Helper()
	oc, oi, ob, od := commandTimeout, dataInitTimeout, dataBlockTimeout, dataTimeout
	commandTimeout, dataInitTimeout, dataBlockTimeout, dataTimeout = cmd, cmd, block, done
	t.Cleanup(func() { commandTimeout, dataInitTimeout, dataBlockTimeout, dataTimeout = oc, oi, ob, od })
}

func bigMessage() []byte {
	line := strings.Repeat("x", 998) + "\r\n"
	return append([]byte("Subject: big\r\n\r\n"), bytes.Repeat([]byte(line), 16<<10)...) // 16 MiB
}

// The server takes a while to start reading the message and a while to
// answer after the dot. Each phase stays under its own limit, so the send
// must go through: the wait for the final answer gets a fresh deadline of
// its own instead of what is left after the data was written.
func TestEachDataPhaseHasItsOwnDeadline(t *testing.T) {
	scaledTimeouts(t, 3*time.Second, 1500*time.Millisecond, 1500*time.Millisecond)
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.dataPause, srv.endPause = time.Second, time.Second
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool, Prepared: true}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	if _, err := r.SendTo(ctx, "reply+t@example.com", []string{"jane@customer.example"}, bigMessage()); err != nil {
		t.Fatalf("each phase was under its limit, but the send failed: %v", err)
	}
}

// Once the whole message and the dot are out, a lost answer may still mean
// the server took the message. The error says so, so nobody tries another
// server or retries at once.
func TestNoAnswerAfterTheDotMayBeDelivered(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.dropAfterDot = true
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := r.SendTo(ctx, "reply+t@example.com", []string{"jane@customer.example"}, []byte("Subject: x\r\n\r\nx\r\n"))
	var md interface{ MaybeDelivered() bool }
	if err == nil || !errors.As(err, &md) || !md.MaybeDelivered() {
		t.Fatalf("want a maybe-delivered error, got %v", err)
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		t.Fatalf("no answer came, so the error must not read as one: %v", err)
	}
}

// A server that does answer after the dot, even with a refusal, has said
// what happened, so that is an ordinary SMTP answer.
func TestAnAnswerAfterTheDotIsNotMaybeDelivered(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.endAnswer = "451 4.3.0 try later"
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := r.SendTo(ctx, "reply+t@example.com", []string{"jane@customer.example"}, []byte("Subject: x\r\n\r\nx\r\n"))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 451 {
		t.Fatalf("want the 451, got %v", err)
	}
	var md interface{ MaybeDelivered() bool }
	if errors.As(err, &md) && md.MaybeDelivered() {
		t.Fatal("a 451 is a clear answer, not maybe delivered")
	}
}

// The caller's own deadline runs out while the server is still checking the
// message after the dot. The server has the whole message by then, so giving
// up would leave a message that may arrive and then be sent again. The wait
// for the final answer keeps its full RFC 5321 section 4.5.3.2.6 time.
func TestTheWaitAfterTheDotOutlastsTheCallersDeadline(t *testing.T) {
	scaledTimeouts(t, 3*time.Second, 3*time.Second, 3*time.Second)
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.endPause = 1500 * time.Millisecond
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := r.SendTo(ctx, "reply+t@example.com", []string{"jane@customer.example"}, []byte("Subject: x\r\n\r\nx\r\n")); err != nil {
		t.Fatalf("the server answered 250 within the RFC wait, but the send failed: %v", err)
	}
}
