package smtpout

import (
	"context"
	"io"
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
}

// RFC 3207 section 4.2: the EHLO answer before TLS is forgotten and the one
// inside TLS is used. A server that writes keywords in upper case before
// TLS and in lower case after it still gets SIZE and BODY=8BITMIME.
func TestTheEHLOAnswerInsideTLSIsReadInAnyCase(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.preEHLO = "250-test\r\n250-SIZE 10\r\n250 STARTTLS\r\n"
	srv.tlsEHLO = "250-test\r\n250-8bitmime\r\n250-size 1000000\r\n250 auth PLAIN\r\n"
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", Username: "u", Password: "p", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.Send(ctx, "reply+t@example.com", "c@mail.example", []byte(sizedMail)); err != nil {
		t.Fatal(err)
	}
	line := mailLine(srv)
	if !strings.Contains(line, " BODY=8BITMIME") || !strings.Contains(line, " SIZE=") {
		t.Fatalf("keywords inside TLS not recognised: %q", line)
	}
	if got := srv.after(); len(got) < 2 || got[0] != "EHLO" || got[1] != "AUTH" {
		t.Fatalf("want one EHLO then AUTH inside TLS, got %q", got)
	}
}

// RFC 5321 section 4.2: the last line of a reply may be only its code. A
// bare "250" ends an EHLO answer, before and inside TLS.
func TestABare250EndsTheEHLOAnswer(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.preEHLO = "250-test\r\n250-STARTTLS\r\n250\r\n"
	srv.tlsEHLO = "250-test\r\n250-8BITMIME\r\n250-SIZE 1000000\r\n250\r\n"
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Send(ctx, "reply+t@example.com", "c@mail.example", []byte(sizedMail)); err != nil {
		t.Fatal(err)
	}
	line := mailLine(srv)
	if !strings.Contains(line, " BODY=8BITMIME") || !strings.Contains(line, " SIZE=") {
		t.Fatalf("keywords before a bare 250 not recognised: %q", line)
	}
}

// After a bare "250" the next line starts a new answer, so its first word
// is left as the server wrote it.
func TestUpperKeywordsEndsAnAnswerAtABareCode(t *testing.T) {
	in := "250-mx.example\r\n250-size 100\r\n250\r\n250 ok sender\r\n"
	want := "250-mx.example\r\n250-SIZE 100\r\n250 \r\n250 ok sender\r\n"
	u := newUpperKeywords(strings.NewReader(in))
	b, _ := io.ReadAll(u)
	if string(b) != want {
		t.Fatalf("got\n%q\nwant\n%q", b, want)
	}
}
