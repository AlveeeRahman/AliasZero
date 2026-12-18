package smtpout

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// testCert is a self-signed certificate for localhost and the pool that
// trusts it.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// tlsServer is an SMTP server that offers STARTTLS with srvCfg and records
// every command it reads after TLS is up.
type tlsServer struct {
	port       string
	ext        []string // extra EHLO keywords offered inside TLS, such as 8BITMIME
	mailAnswer string   // answer to MAIL FROM, "250 ok" when empty
	mu         sync.Mutex
	cmds       []string
	lines      []string // the full command lines
	data       []byte   // the last message sent with DATA, dot-stuffing kept
	// refuse is a recipient the server turns away at RCPT.
	refuse string
	// dropQuit closes the connection on QUIT without an answer.
	dropQuit bool
	// dataPause is how long the server waits after 354 before it reads the
	// message, and endPause how long after the end-of-data dot before it
	// answers with endAnswer ("250 queued" when empty). dropAfterDot closes
	// the connection after the dot without an answer.
	dataPause, endPause time.Duration
	endAnswer           string
	dropAfterDot        bool
	// preEHLO, when set, is the EHLO answer before TLS instead of the usual one.
	preEHLO string
	// tlsEHLO, when set, is the whole EHLO answer inside TLS, ext unused.
	tlsEHLO string
}

func (s *tlsServer) after() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...)
}

func startTLSServer(t *testing.T, srvCfg *tls.Config) *tlsServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	s := &tlsServer{port: port}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, srvCfg)
		}
	}()
	return s
}

func (s *tlsServer) serve(c net.Conn, srvCfg *tls.Config) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	c.Write([]byte("220 test ESMTP\r\n"))
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			if s.preEHLO != "" {
				c.Write([]byte(s.preEHLO))
				continue
			}
			c.Write([]byte("250-test\r\n250-AUTH PLAIN\r\n250 STARTTLS\r\n"))
		case cmd == "STARTTLS":
			c.Write([]byte("220 go ahead\r\n"))
			tc := tls.Server(c, srvCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			s.serveTLS(tc)
			return
		case cmd == "QUIT":
			c.Write([]byte("221 bye\r\n"))
			return
		default:
			c.Write([]byte("530 STARTTLS first\r\n"))
		}
	}
}

func (s *tlsServer) serveTLS(c net.Conn) {
	r := bufio.NewReader(c)
	data := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if data {
			if line == ".\r\n" {
				data = false
				if s.dropAfterDot {
					return
				}
				time.Sleep(s.endPause)
				if s.endAnswer != "" {
					c.Write([]byte(s.endAnswer + "\r\n"))
				} else {
					c.Write([]byte("250 queued\r\n"))
				}
				continue
			}
			s.mu.Lock()
			s.data = append(s.data, line...)
			s.mu.Unlock()
			continue
		}
		cmd := strings.TrimSpace(line)
		s.mu.Lock()
		s.cmds = append(s.cmds, strings.Fields(cmd)[0])
		s.lines = append(s.lines, cmd)
		s.mu.Unlock()
		switch u := strings.ToUpper(cmd); {
		case strings.HasPrefix(u, "EHLO") && s.tlsEHLO != "":
			c.Write([]byte(s.tlsEHLO))
		case strings.HasPrefix(u, "EHLO"):
			ehlo := "250-test\r\n"
			for _, e := range s.ext {
				ehlo += "250-" + e + "\r\n"
			}
			c.Write([]byte(ehlo + "250 AUTH PLAIN\r\n"))
		case strings.HasPrefix(u, "AUTH"):
			c.Write([]byte("235 ok\r\n"))
		case u == "DATA":
			data = true
			s.mu.Lock()
			s.data = nil
			s.mu.Unlock()
			c.Write([]byte("354 go\r\n"))
			time.Sleep(s.dataPause)
		case u == "QUIT":
			if !s.dropQuit {
				c.Write([]byte("221 bye\r\n"))
			}
			return
		case s.mailAnswer != "" && strings.HasPrefix(u, "MAIL"):
			c.Write([]byte(s.mailAnswer + "\r\n"))
		case s.refuse != "" && strings.HasPrefix(u, "RCPT") && strings.Contains(cmd, "<"+s.refuse+">"):
			c.Write([]byte("550 5.1.1 no such user\r\n"))
		default:
			c.Write([]byte("250 ok\r\n"))
		}
	}
}

func serverConfig(cert tls.Certificate, max uint16, groups ...tls.CurveID) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: max, CurvePreferences: groups}
}

func probe(t *testing.T, r Relay) (TLSInfo, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return r.Probe(ctx)
}

func TestTheRelayHopUsesAHybridPostQuantumKeyExchange(t *testing.T) {
	cert, pool := testCert(t)
	// A relay that knows the hybrid groups and the classical ones.
	srv := startTLSServer(t, serverConfig(cert, 0))
	for _, require := range []bool{false, true} {
		info, err := probe(t, Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", RequirePQ: require, roots: pool})
		if err != nil {
			t.Fatalf("require=%v: %v", require, err)
		}
		if info.Version != tls.VersionTLS13 || !info.PostQuantum() {
			t.Fatalf("require=%v: want TLS 1.3 with a hybrid group, got %s", require, info)
		}
	}
}

func TestTheHybridGroupsStayOnWhenGODEBUGTurnsTheDefaultOff(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0,tlssecpmlkem=0")
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0, tls.X25519MLKEM768))
	info, err := probe(t, Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool})
	if err != nil || info.Group != tls.X25519MLKEM768 {
		t.Fatalf("want X25519MLKEM768, got %s, %v", info, err)
	}
}

func TestAClassicalOnlyRelayStillWorksWhenPostQuantumIsOnlyPreferred(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0, tls.X25519))
	var seen []TLSInfo
	info, err := probe(t, Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool, OnTLS: func(i TLSInfo) { seen = append(seen, i) }})
	if err != nil {
		t.Fatal(err)
	}
	if info.PostQuantum() || info.Group != tls.X25519 {
		t.Fatalf("want classical X25519, got %s", info)
	}
	if len(seen) != 1 || seen[0] != info {
		t.Fatalf("OnTLS should hear about the connection once, got %v", seen)
	}
}

func TestRequiredPostQuantumRefusesAClassicalRelayBeforeLoggingIn(t *testing.T) {
	cert, pool := testCert(t)
	for name, srvCfg := range map[string]*tls.Config{
		"X25519 only": serverConfig(cert, 0, tls.X25519, tls.CurveP256),
		"TLS 1.2":     serverConfig(cert, tls.VersionTLS12),
	} {
		srv := startTLSServer(t, srvCfg)
		r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", Username: "user", Password: "secret", RequirePQ: true, roots: pool}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := r.Send(ctx, "reply+t@example.com", "customer@mail.example", []byte("Subject: hi\r\n\r\nhello\r\n"))
		cancel()
		if err == nil || !strings.Contains(err.Error(), "post-quantum") {
			t.Fatalf("%s: want a post-quantum refusal, got %v", name, err)
		}
		for _, c := range srv.after() {
			if c == "AUTH" || c == "MAIL" || c == "DATA" {
				t.Fatalf("%s: %s was sent to a relay without post-quantum key exchange", name, c)
			}
		}
	}
}

func TestSendLogsInOnlyAfterTLS(t *testing.T) {
	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	r := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", Username: "user", Password: "secret", RequirePQ: true, roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.Send(ctx, "reply+t@example.com", "customer@mail.example", []byte("Subject: hi\r\n\r\nhello\r\n")); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(srv.after(), " ")
	if got != "EHLO AUTH MAIL RCPT DATA QUIT" {
		t.Fatalf("commands inside TLS: %q", got)
	}
}

func TestAnUntrustedCertificateIsRefused(t *testing.T) {
	cert, _ := testCert(t)
	_, other := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	_, err := probe(t, Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: other})
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("a certificate nobody trusts must stop the connection, got %v", err)
	}
}
