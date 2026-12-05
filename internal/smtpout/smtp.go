// Package smtpout hands finished messages to an SMTP relay such as Resend,
// Brevo or SMTP2GO. It only authenticates over TLS: STARTTLS on port 587,
// implicit TLS on port 465. This follows internal/mailer in example.com.
package smtpout

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Relay is one SMTP account. Username empty means no authentication.
type Relay struct {
	Host, Port, Username, Password string
	// HelloName is the name sent in EHLO, normally the relay's own domain
	// (ALIASZERO_DOMAIN). Empty uses the domain of the sender address.
	HelloName string
}

// Each SMTP command gets its own deadline, so one slow step can't hang a
// send and a big message is not cut short by a deadline for the whole
// transaction. Sending the message and waiting for the provider's answer
// after the end of DATA get a long one: the provider may scan the mail
// before it answers (RFC 5321 section 4.5.3.2 allows 10 minutes). A
// deadline of the caller's context still applies when it is sooner.
var (
	commandTimeout = time.Minute
	dataTimeout    = 5 * time.Minute
)

// Send delivers raw, an already built message, to rcpt.
func (r Relay) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	addr := net.JoinHostPort(r.Host, r.Port)
	tlsCfg := &tls.Config{ServerName: r.Host, MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	if r.Port == "465" {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}
	// deadline sets the time the next step may take. A TLS connection made
	// by StartTLS reads and writes through conn, so it follows too.
	deadline := func(d time.Duration) {
		dl := time.Now().Add(d)
		if c, ok := ctx.Deadline(); ok && c.Before(dl) {
			dl = c
		}
		_ = conn.SetDeadline(dl)
	}
	deadline(commandTimeout)
	c, err := smtp.NewClient(conn, r.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp greeting: %w", err)
	}
	defer c.Close()
	// net/smtp greets with "localhost" unless told otherwise. RFC 5321
	// section 4.1.4 asks for the client's own name.
	name := r.HelloName
	if name == "" {
		if _, d, ok := strings.Cut(from, "@"); ok && d != "" {
			name = d
		}
	}
	if name != "" {
		if err := c.Hello(name); err != nil {
			return fmt.Errorf("smtp hello: %w", err)
		}
	}
	if r.Port != "465" {
		deadline(commandTimeout)
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("smtp server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if r.Username != "" {
		deadline(commandTimeout)
		if err := c.Auth(smtp.PlainAuth("", r.Username, r.Password, r.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	deadline(commandTimeout)
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	deadline(commandTimeout)
	if err := c.Rcpt(rcpt); err != nil {
		return fmt.Errorf("smtp rcpt: %w", err)
	}
	deadline(commandTimeout)
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	deadline(dataTimeout)
	if _, err := w.Write(CanonicalLines(raw)); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp send: %w", err)
	}
	deadline(commandTimeout)
	return c.Quit()
}

// CanonicalLines turns every bare CR into CRLF. net/smtp dot-stuffs a line
// that starts with a dot only after LF, so a body with CR . CR LF would reach
// the provider unescaped, and a provider that ends lines at a bare CR could
// read what follows as SMTP commands in our authenticated session (SMTP
// smuggling). Bare LF is already turned into CRLF by net/smtp.
func CanonicalLines(raw []byte) []byte {
	n := 0
	for i, c := range raw {
		if c == '\r' && (i+1 == len(raw) || raw[i+1] != '\n') {
			n++
		}
	}
	if n == 0 {
		return raw
	}
	out := make([]byte, 0, len(raw)+n)
	for i, c := range raw {
		out = append(out, c)
		if c == '\r' && (i+1 == len(raw) || raw[i+1] != '\n') {
			out = append(out, '\n')
		}
	}
	return out
}
