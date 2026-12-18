package smtpout

import (
	"context"
	"errors"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sizedMail = "Subject: x\r\n\r\nhello there\r\n"

func mailLine(srv *tlsServer) string {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for _, l := range srv.lines {
		if strings.HasPrefix(strings.ToUpper(l), "MAIL") {
			return l
		}
	}
	return ""
}

func TestSizeIsGivenInMailFromWhenOffered(t *testing.T) {
	srv, err := sendTo(t, []string{"SIZE 1000000"}, "reply+t@example.com", "c@mail.example", []byte(sizedMail))
	if err != nil {
		t.Fatal(err)
	}
	if want := " SIZE=" + strconv.Itoa(len(sizedMail)); !strings.HasSuffix(mailLine(srv), want) {
		t.Fatalf("want %q at the end of %q", want, mailLine(srv))
	}
}

func TestNoSizeParameterWithoutTheExtension(t *testing.T) {
	srv, err := sendTo(t, nil, "reply+t@example.com", "c@mail.example", []byte(sizedMail))
	if err != nil {
		t.Fatal(err)
	}
	if l := mailLine(srv); strings.Contains(l, "SIZE=") || l == "" {
		t.Fatalf("got %q", l)
	}
}

func TestTooBigIsRefusedBeforeMailFrom(t *testing.T) {
	srv, err := sendTo(t, []string{"SIZE 10"}, "reply+t@example.com", "c@mail.example", []byte(sizedMail))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 552 || !strings.HasPrefix(te.Msg, "5.3.4") {
		t.Fatalf("want 552 5.3.4, got %v", err)
	}
	var se SetupError
	if errors.As(err, &se) {
		t.Fatal("a message that is too big reads as a sending-service fault")
	}
	if l := mailLine(srv); l != "" {
		t.Fatalf("MAIL FROM was sent: %q", l)
	}
}

func TestSizeZeroMeansNoLimit(t *testing.T) {
	if _, err := sendTo(t, []string{"SIZE 0"}, "reply+t@example.com", "c@mail.example", []byte(sizedMail)); err != nil {
		t.Fatal(err)
	}
	if _, err := sendTo(t, []string{"SIZE"}, "reply+t@example.com", "c@mail.example", []byte(sizedMail)); err != nil {
		t.Fatal(err)
	}
}

func TestA552ToMailFromIsAboutTheMessage(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.ext = []string{"SIZE 1000000"}
	srv.mailAnswer = "552 5.3.4 message too big"
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := r.Send(ctx, "reply+t@example.com", "c@mail.example", []byte(sizedMail))
	var te *textproto.Error
	var se SetupError
	if !errors.As(err, &te) || te.Code != 552 || errors.As(err, &se) {
		t.Fatalf("want a plain 552, got %v", err)
	}
}
