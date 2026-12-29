package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/server"
	"github.com/AlveeeRahman/AliasZero/internal/store"
	"github.com/emersion/go-msgauth/dkim"
)

// The end-to-end reply check from the 2.2.0 release list. It runs the real
// pieces serve wires together: the settings loaded with their defaults
// (daily cap included), the HTTP /inbound endpoint the Worker posts to, the
// relay and the SMTP relay client, which hands every mail to a local SMTP
// server over STARTTLS. A customer writes to support@, the owner answers the
// reply+ address, and the answer leaves From support@ to the customer. Any
// answer from /inbound other than 200 fails the test, because the Worker
// turns a 4xx into a bounce and a 503 into "421 4.3.0" at the sender, which
// is how replies got stuck before.

// smtpSink is a small SMTP server that only talks after STARTTLS and keeps
// every message it takes.
type smtpSink struct {
	ln   net.Listener
	tls  *tls.Config
	mu   sync.Mutex
	mail []sunk
	// refuse, when set, is the answer to each message instead of 250.
	refuse string
}

type sunk struct {
	from string
	rcpt []string
	data []byte
}

func newSMTPSink(t *testing.T) (*smtpSink, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtp sink"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpSink{ln: ln, tls: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s, pool
}

func (s *smtpSink) port() string {
	_, p, _ := net.SplitHostPort(s.ln.Addr().String())
	return p
}

// refuseWith has every message refused with answer from now on, or taken
// again when answer is empty.
func (s *smtpSink) refuseWith(answer string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = answer
}

func (s *smtpSink) got() []sunk {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sunk(nil), s.mail...)
}

func (s *smtpSink) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	say := func(line string) { w.WriteString(line + "\r\n"); w.Flush() }
	secure := false
	var cur sunk
	say("220 sink.test ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			if secure {
				say("250-sink.test\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 AUTH PLAIN LOGIN")
			} else {
				say("250-sink.test\r\n250 STARTTLS")
			}
		case cmd == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, s.tls)
			if tc.Handshake() != nil {
				return
			}
			c, secure = tc, true
			r, w = bufio.NewReader(c), bufio.NewWriter(c)
		case !secure:
			say("530 5.7.0 STARTTLS first")
		case strings.HasPrefix(cmd, "AUTH"):
			say("235 2.7.0 ok")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			cur = sunk{from: addrIn(line)}
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			cur.rcpt = append(cur.rcpt, addrIn(line))
			say("250 ok")
		case cmd == "DATA":
			say("354 go ahead")
			var b bytes.Buffer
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
			cur.data = b.Bytes()
			s.mu.Lock()
			answer := s.refuse
			if answer == "" {
				answer = "250 2.0.0 queued"
				s.mail = append(s.mail, cur)
			}
			s.mu.Unlock()
			say(answer)
		case cmd == "RSET", cmd == "NOOP":
			say("250 ok")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("502 5.5.2 not here")
		}
	}
}

func addrIn(line string) string {
	a, b := strings.Index(line, "<"), strings.Index(line, ">")
	if a < 0 || b < a {
		return ""
	}
	return line[a+1 : b]
}

// e2e is one running relay behind its HTTP endpoint.
type e2e struct {
	srv    *httptest.Server
	secret []byte
	sink   *smtpSink
	cfg    config.Config
	key    *rsa.PrivateKey
	tick   int64 // seconds added to the clock, so each try is signed anew
}

func startE2E(t *testing.T, extra map[string]string) *e2e {
	t.Helper()
	sink, roots := newSMTPSink(t)
	secret := "e2e-" + strings.Repeat("s", 60)
	env := map[string]string{
		"ALIASZERO_SECRET":        secret,
		"ALIASZERO_DOMAIN":        "example.com",
		"ALIASZERO_ALIASES":       "Example Support <support@example.com>",
		"ALIASZERO_OWNERS":        "owner@gmail.example",
		"ALIASZERO_SEND":          "relay",
		"ALIASZERO_SMTP_HOST":     "127.0.0.1",
		"ALIASZERO_SMTP_PORT":     sink.port(),
		"ALIASZERO_SMTP_USERNAME": "relay-user",
		"ALIASZERO_SMTP_PASSWORD": "relay-password",
		"ALIASZERO_DB_PATH":       filepath.Join(t.TempDir(), "aliaszero.db"),
		"ALIASZERO_LINE":          "off",
	}
	for k, v := range extra {
		env[k] = v
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	dataKey, _ := seal.ParseKey(seal.NewKeyHex())
	sl, err := seal.New(dataKey)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.DBPath, sl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	// The owner's mail provider signs with this key, published at
	// s1._domainkey.gmail.example. Only the lookup is a stand-in.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	record := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
	ownerDKIMLookup = func(name string) ([]string, error) {
		if name == "s1._domainkey.gmail.example" {
			return []string{record}, nil
		}
		return nil, errors.New("no such record")
	}
	t.Cleanup(func() { ownerDKIMLookup = nil })

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	enc, _, err := pgpPolicy(ctx, cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	out := smtpRelay(cfg, log)
	out.Host, out.Port = "127.0.0.1", sink.port() // also when ALIASZERO_SMTP_HOST names a real service
	out.RootCAs = roots
	wm, err := wireMail(cfg, st, enc, nil, out, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	h := (&server.Server{Secret: []byte(cfg.Secret), Relay: wm.inbound, Log: log}).Routes()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &e2e{srv: srv, secret: []byte(cfg.Secret), sink: sink, cfg: cfg, key: key}
}

// post sends raw to /inbound the way the Worker does and returns the status
// and body.
func (e *e2e) post(t *testing.T, from, to string, raw []byte) (int, string) {
	t.Helper()
	e.tick++
	ts := strconv.FormatInt(time.Now().Unix()+e.tick, 10)
	req, _ := http.NewRequest("POST", e.srv.URL+"/inbound", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "message/rfc822")
	req.Header.Set("X-AliasZero-Timestamp", ts)
	req.Header.Set("X-AliasZero-From", from)
	req.Header.Set("X-AliasZero-To", to)
	req.Header.Set("X-AliasZero-Signature", server.Sign(e.secret, ts, from, to, raw))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// mustTake fails loudly on anything but 200: a 4xx is a bounce at the
// sender, a 503 is the 421 that held replies at the sender's provider.
func (e *e2e) mustTake(t *testing.T, step, from, to string, raw []byte) {
	t.Helper()
	code, body := e.post(t, from, to, raw)
	if code != http.StatusOK {
		what := "a bounce at the sender"
		if code == http.StatusServiceUnavailable {
			what = "421 4.3.0 at the sender, mail waits at their provider"
		}
		t.Fatalf("%s: /inbound answered %d %s, which the Worker turns into %s", step, code, strings.TrimSpace(body), what)
	}
}

func (e *e2e) sign(t *testing.T, raw string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := dkim.Sign(&b, strings.NewReader(raw), &dkim.SignOptions{
		Domain: "gmail.example", Selector: "s1", Signer: e.key,
		HeaderKeys: []string{"From", "To", "Subject", "Date", "Message-ID", "In-Reply-To", "References"},
	}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

var e2eReplyAddr = regexp.MustCompile(`reply\+([a-z2-7]{20})@example\.com`)

// mailDate is a Date header d from now. The relay refuses an owner's reply
// with a Date older than relay.MaxReplyAge, so a fixed one stops working.
func mailDate(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC1123Z) }

// customerMailN is customer mail as the Worker posts it, with the
// Authentication-Results header Cloudflare Email Routing adds on top.
func customerMailN(n int) []byte {
	return []byte(strings.ReplaceAll(fmt.Sprintf(`Authentication-Results: mx.cloudflare.net; dkim=pass header.d=customer.example; spf=pass smtp.mailfrom=bounces@customer.example; dmarc=pass header.from=customer.example
From: Jane Doe <jane%d@customer.example>
To: support@example.com
Subject: Question %d
Date: %s
Message-ID: <c%d@customer.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello, does it work on ESP32?
`, n, n, mailDate(-time.Hour), n), "\n", "\r\n"))
}

func ownerReplyN(token string, n int) string {
	return strings.ReplaceAll(fmt.Sprintf(`From: Owner Name <owner@gmail.example>
To: Jane Doe <reply+%s@example.com>
Subject: Re: Question %d
Date: %s
Message-ID: <CAowner%d@mail.gmail.example>
In-Reply-To: <c%d@customer.example>
References: <c%d@customer.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Yes, it runs on ESP32-S3.
`, token, n, mailDate(0), n, n, n), "\n", "\r\n")
}

// converse runs one customer mail and the owner's answer and returns the
// reply+ token.
func (e *e2e) converse(t *testing.T, n int) string {
	t.Helper()
	before := len(e.sink.got())
	e.mustTake(t, fmt.Sprintf("customer mail %d to support@", n), "bounces@customer.example", "support@example.com", customerMailN(n))
	got := e.sink.got()
	if len(got) != before+1 {
		t.Fatalf("customer mail %d: the SMTP relay took %d messages, want 1", n, len(got)-before)
	}
	fwd := got[len(got)-1]
	if fwd.from != "support@example.com" || len(fwd.rcpt) != 1 || fwd.rcpt[0] != "owner@gmail.example" {
		t.Fatalf("forward %d envelope %s -> %v", n, fwd.from, fwd.rcpt)
	}
	m, err := mail.ReadMessage(bytes.NewReader(fwd.data))
	if err != nil {
		t.Fatal(err)
	}
	sub := e2eReplyAddr.FindStringSubmatch(m.Header.Get("Reply-To"))
	if sub == nil {
		t.Fatalf("forward %d has no reply+ address in Reply-To: %q", n, m.Header.Get("Reply-To"))
	}
	token := sub[1]
	rcpt := "reply+" + token + "@example.com"
	e.mustTake(t, fmt.Sprintf("owner reply %d to reply+", n), "owner@gmail.example", rcpt, e.sign(t, ownerReplyN(token, n)))
	got = e.sink.got()
	if len(got) != before+2 {
		t.Fatalf("owner reply %d: the SMTP relay took %d messages after the forward, want 1", n, len(got)-before-1)
	}
	out := got[len(got)-1]
	want := fmt.Sprintf("jane%d@customer.example", n)
	from := out.from
	if sesHost(e.cfg.SMTPHost) && strings.HasPrefix(from, "reply+b.") {
		from = "support@example.com" // a bounce address, which SES never shows the customer
	}
	if from != "support@example.com" || len(out.rcpt) != 1 || out.rcpt[0] != want {
		t.Fatalf("reply %d envelope %s -> %v, want support@example.com -> %s", n, out.from, out.rcpt, want)
	}
	rm, err := mail.ReadMessage(bytes.NewReader(out.data))
	if err != nil {
		t.Fatal(err)
	}
	if from := rm.Header.Get("From"); !strings.Contains(from, "<support@example.com>") {
		t.Fatalf("reply %d From %q, want support@example.com", n, from)
	}
	head := string(out.data[:bytes.Index(out.data, []byte("\r\n\r\n"))])
	for _, leak := range []string{"owner@gmail.example", "gmail.example", "reply+"} {
		if strings.Contains(head, leak) {
			t.Fatalf("reply %d header shows %q", n, leak)
		}
	}
	return token
}

func TestEndToEndReplyLeavesAsSupport(t *testing.T) {
	e := startE2E(t, nil)
	if e.cfg.DailySendLimit != 90 {
		t.Fatalf("default daily cap is %d, the release notes say 90", e.cfg.DailySendLimit)
	}
	e.converse(t, 1)
}

// A busy but normal day under the default cap: every customer mail is
// forwarded and every answer goes out, with no 503 anywhere.
func TestEndToEndADayOfRepliesStaysUnderTheDefaultCap(t *testing.T) {
	e := startE2E(t, nil)
	for n := 1; n <= 30; n++ {
		e.converse(t, n)
	}
	if got := len(e.sink.got()); got != 60 {
		t.Fatalf("sent %d, want 60", got)
	}
}

// At the cap the relay answers 503 so the sender's provider keeps the mail
// and tries again, and the owner gets one plain note saying why, instead of
// replies waiting without a word.
func TestEndToEndTheCapIsNeverSilent(t *testing.T) {
	e := startE2E(t, map[string]string{"ALIASZERO_DAILY_SEND_LIMIT": "5"})
	tok := e.converse(t, 1) // 2 sends
	e.converse(t, 2)        // 4 sends: forwards stop at 4 (one fifth kept for replies)
	before := len(e.sink.got())
	code, body := e.post(t, "bounces@customer.example", "support@example.com", customerMailN(3))
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "sending limit") {
		t.Fatalf("forward past the cap: %d %s, want 503 sending limit reached", code, body)
	}
	got := e.sink.got()
	if len(got) != before+1 {
		t.Fatalf("at the cap the relay sent %d messages, want exactly the owner's note", len(got)-before)
	}
	note := got[len(got)-1]
	if len(note.rcpt) != 1 || note.rcpt[0] != "owner@gmail.example" || !bytes.Contains(bytes.ToLower(note.data), []byte("limit")) {
		t.Fatalf("owner note missing or wrong: %s -> %v", note.from, note.rcpt)
	}
	// The part kept for the owner still lets one more answer out.
	raw := e.sign(t, strings.Replace(ownerReplyN(tok, 1), "CAowner1@", "CAowner1b@", 1))
	e.mustTake(t, "owner reply in the kept part", "owner@gmail.example", "reply+"+tok+"@example.com", raw)
	// A second customer mail past the cap sends no second note.
	before = len(e.sink.got())
	if code, _ := e.post(t, "bounces@customer.example", "support@example.com", customerMailN(4)); code != http.StatusServiceUnavailable {
		t.Fatalf("second forward past the cap: %d", code)
	}
	if n := len(e.sink.got()) - before; n != 0 {
		t.Fatalf("a second note went out (%d messages)", n)
	}
}
