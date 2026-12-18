package smtpout

import (
	"context"
	"strings"
	"testing"
	"time"
)

// RFC 5321 section 2.4: EHLO keywords are not case sensitive. A server that
// writes them in lower case, before and after TLS, still gets STARTTLS,
// SIZE and BODY=8BITMIME.
func TestEHLOKeywordsAreNotCaseSensitive(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.preEHLO = "250-test\r\n250-auth PLAIN\r\n250 starttls\r\n"
	srv.ext = []string{"8bitmime", "Size 1000000"}
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.Send(ctx, "reply+t@example.com", "c@mail.example", []byte(sizedMail)); err != nil {
		t.Fatal(err)
	}
	line := mailLine(srv)
	if !strings.Contains(line, " BODY=8BITMIME") || !strings.Contains(line, " SIZE=") {
		t.Fatalf("lower-case keywords not recognised: %q", line)
	}
}

// Only the keyword lines of a multi-line 250 answer are changed: the first
// line, other answers and parameter values stay as the server wrote them.
func TestUpperKeywordsChangesOnlyKeywords(t *testing.T) {
	in := "220 mx.example ready\r\n250-mx.example hello\r\n250-size 100\r\n250-auth plain login\r\n250 starttls\r\n250 2.0.0 ok queued\r\n550-first line\r\n550 more\r\n"
	want := "220 mx.example ready\r\n250-mx.example hello\r\n250-SIZE 100\r\n250-AUTH plain login\r\n250 STARTTLS\r\n250 2.0.0 ok queued\r\n550-first line\r\n550 more\r\n"
	u := newUpperKeywords(strings.NewReader(in))
	var b strings.Builder
	buf := make([]byte, 7) // small reads cross line ends
	for {
		n, err := u.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if b.String() != want {
		t.Fatalf("got\n%q\nwant\n%q", b.String(), want)
	}
	if !u.changed {
		t.Fatal("changed not set")
	}
}
