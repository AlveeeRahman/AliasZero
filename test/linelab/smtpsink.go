package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// smtpSink is an SMTP server with STARTTLS that writes each message to dir
// as NNN.eml with a first line "X-Lab: from=... rcpt=... tls=...". It
// stands in for the SMTP provider, so the SMTP path can be checked.
func smtpSink(addr, certFile, keyFile, dir string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	var seq atomic.Int64
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go sinkConn(c, tc, dir, &seq)
	}
}

func sinkConn(c net.Conn, tc *tls.Config, dir string, seq *atomic.Int64) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	r := bufio.NewReader(c)
	w := func(s string) { fmt.Fprintf(c, "%s\r\n", s) }
	w("220 sink.example ESMTP lab")
	var from string
	var rcpts []string
	tlsInfo := "none"
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			if tlsInfo == "none" {
				w("250-sink.example\r\n250-8BITMIME\r\n250 STARTTLS")
			} else {
				w("250-sink.example\r\n250 8BITMIME")
			}
		case cmd == "STARTTLS":
			w("220 go ahead")
			tlc := tls.Server(c, tc)
			if err := tlc.Handshake(); err != nil {
				return
			}
			st := tlc.ConnectionState()
			tlsInfo = fmt.Sprintf("%s/%s", tls.VersionName(st.Version), st.CurveID)
			c = tlc
			r = bufio.NewReader(c)
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			from = strings.Trim(strings.TrimSpace(line)[10:], "<> \r\n")
			if i := strings.IndexByte(from, ' '); i > 0 {
				from = strings.Trim(from[:i], "<>")
			}
			rcpts = nil
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			rcpts = append(rcpts, strings.Trim(strings.TrimSpace(line)[8:], "<> \r\n"))
			w("250 ok")
		case cmd == "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			n := seq.Add(1)
			head := fmt.Sprintf("X-Lab: from=%s rcpt=%s tls=%s\r\n", from, strings.Join(rcpts, ","), tlsInfo)
			os.WriteFile(filepath.Join(dir, fmt.Sprintf("%03d.eml", n)), []byte(head+b.String()), 0o644)
			w("250 queued")
		case cmd == "RSET", cmd == "NOOP":
			w("250 ok")
		case cmd == "QUIT":
			w("221 bye")
			return
		default:
			w("502 not here")
		}
	}
}
