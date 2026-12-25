// Package smtpout hands finished messages to an SMTP server: the SMTP relay
// with ALIASZERO_SEND=relay, or the receiving mail server when
// internal/directsend delivers mail itself. It
// only talks over TLS: STARTTLS on port 587 or 25, implicit TLS on port 465,
// and on 2465, the second port Amazon SES has for it.
package smtpout

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mimefix"
	"github.com/AlveeeRahman/AliasZero/internal/safenet"
)

// Relay is one SMTP account. Username empty means no authentication.
type Relay struct {
	Host, Port, Username, Password string
	// HelloName is the name sent in EHLO, normally the relay's own domain
	// (ALIASZERO_DOMAIN). Empty uses the domain of the sender address.
	HelloName string
	// RequirePQ refuses to send unless the TLS connection to the relay uses
	// TLS 1.3 with a hybrid post-quantum key exchange (ALIASZERO_SMTP_PQ=require).
	// Off, the hybrid groups are still offered first and a classical one is
	// taken only when the relay knows no hybrid group.
	RequirePQ bool
	// OnTLS, if set, is told the TLS version and key exchange of each
	// connection, so the service can log them.
	OnTLS func(TLSInfo)
	// Prepared says raw is already final: CRLF line ends, 7-bit safe and
	// perhaps DKIM-signed. It is then sent byte for byte, since any change
	// would break the signature, after any Headers.
	Prepared bool
	// SkipVerify takes TLS without checking the server's certificate. Only
	// internal/directsend sets it, and only when the operator chose
	// opportunistic TLS and the receiving domain has no enforced MTA-STS
	// policy. The connection is still encrypted, but not proven to reach
	// the right server.
	SkipVerify bool
	// RootCAs, when set, is trusted instead of the system's roots (tests).
	RootCAs *x509.CertPool
	// VerifyConnection, when set, runs after the TLS handshake and can
	// refuse the connection. internal/directsend uses it for DANE, together
	// with SkipVerify, since DANE replaces the usual certificate checks.
	VerifyConnection func(tls.ConnectionState) error
	// Dial, when set, opens the TCP connection instead of a plain dialer,
	// for example through a SOCKS5 proxy.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// PublicOnly makes the plain dialer refuse every address that is not an
	// ordinary public one (loopback, private, link-local and the like).
	// internal/directsend sets it, since a stranger's DNS picks the address
	// of an MX host. A Dial of its own does its own check.
	PublicOnly bool
	// Plain sends without STARTTLS. Only internal/directsend sets it, and
	// only to deliver a TLS report (RFC 8460 section 3 says reports MUST be
	// delivered despite TLS failures) to a server whose TLS just failed.
	// It is refused with a Username, so no password ever goes in clear.
	Plain bool
	// IPFamily is "ipv4" or "ipv6" to connect over that family only, empty
	// for either. SourceIP, when set, is the local address the connection
	// leaves from. Both serve direct delivery, where each sending IP needs
	// its own reverse DNS. With Dial set, only IPFamily applies, as the
	// network Dial is given.
	IPFamily string
	SourceIP net.IP

	// AccountFault, when set, reports whether a 5xx answer to RCPT or to the
	// message is about the account or domain that sends and not about the
	// message. Such an answer comes back as a SetupError.
	AccountFault func(*textproto.Error) bool

	// TLSFromStart, when set, reports whether TLS starts with the connection
	// on the port, for a relay service with more such ports than 465 and
	// 2465. It can only add ports: 465 and 2465 always start with TLS.
	TLSFromStart func(port string) bool

	// Headers, when set, returns header lines (each ending in CRLF) to put in
	// front of a message, given the value of its Message-ID header. A relay
	// service reads them, such as Postmark's X-PM-KeepID. They go on after
	// the message's own header is checked and folded, and before any other
	// header, the way a relay adds trace fields (RFC 5321 section 4.4).
	Headers func(messageID string) string

	roots *x509.CertPool // tests only: trust this pool instead of the system's
}

// TLSInfo is what one connection to the relay negotiated.
type TLSInfo struct {
	Version uint16
	Group   tls.CurveID
}

// PostQuantum reports whether the key exchange was a hybrid post-quantum one.
func (i TLSInfo) PostQuantum() bool { return slices.Contains(hybridGroups, i.Group) }

func (i TLSInfo) String() string {
	return tls.VersionName(i.Version) + ", key exchange " + i.Group.String()
}

// hybridGroups combine ML-KEM (FIPS 203) with a classical curve, so the
// session key stays safe unless both are broken. Go offers them by default
// from 1.24 and 1.26, but GODEBUG=tlsmlkem=0 or tlssecpmlkem=0 would turn the
// defaults off. Naming them here keeps them on. crypto/tls picks among these
// in its own order and ignores the order of the list.
var hybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// ErrNotPostQuantum means RequirePQ is on and the relay did not agree on a
// hybrid post-quantum key exchange. Nothing was sent.
var ErrNotPostQuantum = errors.New("the SMTP relay did not agree on a post-quantum key exchange (TLS 1.3 with X25519MLKEM768 or another hybrid group), nothing was sent; set ALIASZERO_SMTP_PQ=prefer to allow classical key exchange")

func (r Relay) tlsConfig() *tls.Config {
	roots := r.roots
	if roots == nil {
		roots = r.RootCAs
	}
	cfg := &tls.Config{ServerName: r.Host, MinVersion: tls.VersionTLS12, RootCAs: roots, InsecureSkipVerify: r.SkipVerify, VerifyConnection: r.VerifyConnection}
	if r.RequirePQ {
		cfg.MinVersion = tls.VersionTLS13
		cfg.CurvePreferences = slices.Clone(hybridGroups)
	} else {
		cfg.CurvePreferences = append(slices.Clone(hybridGroups), tls.X25519, tls.CurveP256, tls.CurveP384)
	}
	return cfg
}

// checkTLS reports the connection and, with RequirePQ, refuses a classical one.
func (r Relay) checkTLS(st tls.ConnectionState) error {
	info := TLSInfo{Version: st.Version, Group: st.CurveID}
	if r.OnTLS != nil {
		r.OnTLS(info)
	}
	if r.RequirePQ && (info.Version < tls.VersionTLS13 || !info.PostQuantum()) {
		return ErrNotPostQuantum
	}
	return nil
}

// Each step of a send gets its own deadline, the minimum RFC 5321 section
// 4.5.3.2 sets for an SMTP client, so one slow step can't hang a send and
// a slow but working server is not cut off: the greeting, EHLO, STARTTLS,
// AUTH, MAIL and RCPT 5 minutes each (4.5.3.2.1 to 4.5.3.2.3), the DATA
// command 2 minutes (4.5.3.2.4), each block of the message 3 minutes
// (4.5.3.2.5) and the answer after the end of the data 10 minutes
// (4.5.3.2.6), since the server may scan the mail before it answers.
// Stalwart sets the same steps apart (crates/smtp/src/outbound/session.rs,
// timeout_mail, timeout_rcpt and timeout_data). A deadline of the caller's
// context still applies when it is sooner, except to the wait after the
// end of the data.
var (
	commandTimeout   = 5 * time.Minute
	dataInitTimeout  = 2 * time.Minute
	dataBlockTimeout = 3 * time.Minute
	dataTimeout      = 10 * time.Minute
)

// dataBlock is how much of the message is written under one data-block
// deadline.
const dataBlock = 64 << 10

// ErrNoSTARTTLS means the server did not offer STARTTLS, so nothing was
// sent: this package only talks over TLS.
var ErrNoSTARTTLS = errors.New("smtp server does not offer STARTTLS")

// TLSError is a failure while setting up TLS: the handshake, the
// certificate check, or the protocol and key exchange the relay asks for.
// TLS reporting (RFC 8460) tells these apart from other failures.
type TLSError struct{ Err error }

func (e TLSError) Error() string { return e.Err.Error() }
func (e TLSError) Unwrap() error { return e.Err }

// SetupError is a failure before any message was offered: the connection,
// the greeting, EHLO, STARTTLS, AUTH or MAIL FROM, or one that AccountFault
// knows from a later answer. A 5xx here says the
// sending service won't take mail from this relay at all, for example a
// revoked API key or an unverified sending domain. It says nothing about the
// message, so the message must not bounce for it.
type SetupError struct{ Err error }

func (e SetupError) Error() string { return e.Err.Error() }
func (e SetupError) Unwrap() error { return e.Err }

// SendingServiceFault marks the error for callers that don't import this
// package.
func (e SetupError) SendingServiceFault() bool { return true }

// AfterDataError is a failure after the whole message and the end-of-data
// dot went out, with no answer from the server: a timeout or a dropped
// connection. The server may have taken the message, so another server or
// a quick retry could deliver a second copy (RFC 5321 section 4.5.3.2.6).
type AfterDataError struct{ Err error }

func (e AfterDataError) Error() string { return e.Err.Error() }
func (e AfterDataError) Unwrap() error { return e.Err }

// MaybeDelivered marks the error for callers that don't import this
// package.
func (e AfterDataError) MaybeDelivered() bool { return true }

// ErrLongHeader refuses a message with a header line over 998 characters
// that has no space to fold at (RFC 5322 section 2.1.1). It is final: the
// message itself is at fault, so no server would take it.
var ErrLongHeader = &textproto.Error{Code: 554, Msg: "5.6.0 a header line is longer than 998 characters and cannot be folded"}

// Send delivers raw, an already built message, to rcpt.
func (r Relay) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	_, err := r.SendTo(ctx, from, []string{rcpt}, raw)
	return err
}

// SendTo delivers raw to several recipients in one transaction. The first
// recipient must be taken, or nothing is sent. A later recipient the server
// refuses, or one it can't take for lack of SMTPUTF8, is left out and
// returned in refused with the server's answer.
func (r Relay) SendTo(ctx context.Context, from string, rcpts []string, raw []byte) (refused map[string]error, err error) {
	if len(rcpts) == 0 {
		return nil, errors.New("smtp: no recipient")
	}
	// A header line that cannot be folded is the message's own fault, so
	// it is refused before any connection is made.
	// Each address goes on the wire with its local part quoted where it
	// must be and its domain in ASCII (RFC 5321 section 4.1.2, RFC 5890).
	// One that has no such form is refused before any connection.
	from, err = WireAddress(from)
	if err != nil {
		return nil, &textproto.Error{Code: 553, Msg: "5.1.7 the sender address is not a single valid mailbox"}
	}
	wires := make([]string, len(rcpts))
	wireErr := make([]error, len(rcpts))
	for i, rcpt := range rcpts {
		if wires[i], wireErr[i] = WireAddress(rcpt); wireErr[i] == nil {
			wireErr[i] = CheckEnvelope("", wires[i])
		} else {
			wireErr[i] = &textproto.Error{Code: 553, Msg: "5.1.3 the recipient address is not a single valid mailbox"}
		}
	}
	if err := CheckEnvelope(from, wires[0]); err != nil {
		return nil, err
	}
	if wireErr[0] != nil {
		return nil, wireErr[0]
	}
	folded := raw
	if !r.Prepared {
		// The same header check as direct delivery, so the relay (such as
		// Resend) gets ASCII domains and no address header it could read
		// differently from the receiver.
		canon, err := AddressHeaders(CanonicalLines(raw))
		if err != nil {
			return nil, err
		}
		if folded, err = mimefix.FoldHeader(canon); err != nil {
			return nil, ErrLongHeader
		}
	}
	if r.Headers != nil {
		if h := r.Headers(headerValue(folded, "Message-Id")); h != "" {
			folded = append([]byte(h), folded...)
		}
	}
	c, deadline, err := r.open(ctx, from)
	if err != nil {
		return nil, SetupError{err}
	}
	defer c.Close()
	if r.Username != "" {
		deadline(commandTimeout)
		if err := c.Auth(smtp.PlainAuth("", r.Username, r.Password, r.Host)); err != nil {
			return nil, SetupError{fmt.Errorf("smtp auth: %w", err)}
		}
	}
	// RFC 6531 section 3.2: without SMTPUTF8 a message to or from an
	// address with non-ASCII letters is refused here, with the status the
	// RFC gives, instead of failing somewhere down the line.
	utf8OK, _ := c.Extension("SMTPUTF8")
	noUTF8 := &textproto.Error{Code: 553, Msg: "5.6.7 the mail provider does not take addresses with non-ASCII letters (it does not offer SMTPUTF8)"}
	if !utf8OK && (!ascii(from) || !ascii(wires[0])) {
		return nil, noUTF8
	}
	// A prepared message keeps its bytes, with any Headers in front of
	// them: a header added above a DKIM signature leaves it valid, since
	// the signature names the fields it covers (RFC 6376 section 5.4).
	data := folded
	if !r.Prepared {
		eightBit, _ := c.Extension("8BITMIME")
		data, _ = mimefix.Fix(folded, eightBit)
	}
	// RFC 6531 section 3.2 again: raw UTF-8 in the header section (RFC
	// 6532) needs SMTPUTF8 just as an address does. 8BITMIME covers only
	// the body, so such a message is refused rather than sent.
	if !utf8OK && needsUTF8(from, wires[:1], data) {
		return nil, &textproto.Error{Code: 553, Msg: "5.6.7 the mail provider does not take non-ASCII text in the header (it does not offer SMTPUTF8)"}
	}
	// RFC 1870: a server that names a size limit in EHLO is told the size in
	// MAIL FROM, and a message over its limit is refused here as final,
	// before any of it is sent.
	limit, sized := sizeLimit(c)
	if sized && limit > 0 && int64(len(data)) > limit {
		return nil, &textproto.Error{Code: 552, Msg: "5.3.4 the message is larger than the receiving mail server takes"}
	}
	// RFC 6531 section 3.4: SMTPUTF8 only for mail that needs it.
	utf8 := utf8OK && needsUTF8(from, wires, data)
	deadline(commandTimeout)
	if err := mailFrom(c, from, len(data), sized, utf8); err != nil {
		var te *textproto.Error
		if errors.As(err, &te) && te.Code >= 500 && r.AccountFault != nil && r.AccountFault(te) {
			// Some services give a used-up allowance as a 552 here, which
			// would otherwise read as a size refusal of this message.
			return nil, SetupError{fmt.Errorf("smtp mail from: %w", err)}
		}
		if sized && errors.As(err, &te) && te.Code == 552 {
			// A size refusal is about this message, not the sending service.
			return nil, fmt.Errorf("smtp mail from: %w", err)
		}
		return nil, SetupError{fmt.Errorf("smtp mail from: %w", err)}
	}
	for i, rcpt := range rcpts {
		wire := wires[i]
		if wireErr[i] != nil {
			refused = addRefused(refused, rcpt, wireErr[i])
			continue
		}
		if !utf8OK && !ascii(wire) {
			refused = addRefused(refused, rcpt, noUTF8)
			continue
		}
		deadline(commandTimeout)
		if err := c.Rcpt(wire); err != nil {
			if i == 0 {
				return nil, r.accountFault(fmt.Errorf("smtp rcpt: %w", err))
			}
			refused = addRefused(refused, rcpt, fmt.Errorf("smtp rcpt: %w", err))
		}
	}
	if err := sendData(c.Client, deadline, data); err != nil {
		return nil, r.accountFault(err)
	}
	// The 250 to the end of DATA means the server has taken the message
	// (RFC 5321 section 6.1), and closing the connection now does not undo a
	// finished transaction (section 4.1.1.10). So QUIT is a courtesy: its
	// answer, or a dropped connection, must not turn a delivery into a
	// failure the caller would send again. Stalwart does the same: its quit
	// waits at most 10 seconds and ignores the outcome
	// (crates/smtp/src/outbound/client.rs).
	quit(c.Client, deadline)
	return refused, nil
}

// accountFault wraps err in a SetupError when AccountFault says so.
func (r Relay) accountFault(err error) error {
	var te *textproto.Error
	if r.AccountFault != nil && errors.As(err, &te) && te.Code >= 500 && r.AccountFault(te) {
		return SetupError{err}
	}
	return err
}

// implicitTLS reports whether TLS starts with the connection.
func (r Relay) implicitTLS() bool {
	return r.Port == "465" || r.Port == "2465" || r.TLSFromStart != nil && r.TLSFromStart(r.Port)
}

// headerValue is the unfolded value of the first header field called name
// in the header section of raw, "" when there is none.
func headerValue(raw []byte, name string) string {
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if end < 0 {
		end = len(raw)
	}
	lines := strings.Split(string(raw[:end]), "\r\n")
	for i := 0; i < len(lines); i++ {
		k, v, ok := strings.Cut(lines[i], ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), name) {
			continue
		}
		for i+1 < len(lines) && (strings.HasPrefix(lines[i+1], " ") || strings.HasPrefix(lines[i+1], "\t")) {
			i++
			v += lines[i]
		}
		return strings.TrimSpace(v)
	}
	return ""
}

// sendData sends DATA, the message and the end-of-data dot, and reads the
// answer. net/smtp's Data writer flushes the dot and reads the answer in one
// Close, under one deadline, so the textproto connection is driven here to
// give each step its own.
func sendData(c *smtp.Client, deadline func(time.Duration), data []byte) error {
	deadline(dataInitTimeout)
	id, err := c.Text.Cmd("DATA")
	if err == nil {
		c.Text.StartResponse(id)
		_, _, err = c.Text.ReadResponse(354)
		c.Text.EndResponse(id)
	}
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	w := c.Text.DotWriter()
	for len(data) > 0 {
		n := min(len(data), dataBlock)
		deadline(dataBlockTimeout)
		if _, err := w.Write(data[:n]); err != nil {
			return fmt.Errorf("smtp write: %w", err)
		}
		data = data[n:]
	}
	// Close writes the dot. From here on the server may have the whole
	// message, so a failure without an answer may still be a delivery.
	deadline(dataBlockTimeout)
	if err := w.Close(); err != nil {
		return AfterDataError{fmt.Errorf("smtp send, no answer after the end of the data: %w", err)}
	}
	// The server may be checking the message before it answers. Giving up
	// early, even at the caller's own deadline, leaves a message that may
	// arrive and then be sent again, the duplicate section 4.5.3.2.6 warns
	// of. So this wait keeps its full time.
	deadline(-dataTimeout)
	if _, _, err := c.Text.ReadResponse(250); err != nil {
		var te *textproto.Error
		if errors.As(err, &te) {
			return fmt.Errorf("smtp send: %w", err)
		}
		return AfterDataError{fmt.Errorf("smtp send, no answer after the end of the data: %w", err)}
	}
	return nil
}

// quitTimeout bounds the courtesy QUIT after the work is done.
var quitTimeout = 10 * time.Second

// quit sends QUIT and reads the answer, ignoring any failure.
func quit(c *smtp.Client, deadline func(time.Duration)) {
	deadline(quitTimeout)
	_ = c.Quit()
}

func addRefused(m map[string]error, rcpt string, err error) map[string]error {
	if m == nil {
		m = map[string]error{}
	}
	m[rcpt] = err
	return m
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Probe connects to the relay, sets up TLS as Send would and leaves again
// without logging in or sending. aliaszero doctor uses it to show what the
// hop to the relay negotiates. With RequirePQ, a classical key exchange is
// returned together with ErrNotPostQuantum.
func (r Relay) Probe(ctx context.Context) (TLSInfo, error) {
	var info TLSInfo
	next := r.OnTLS
	r.OnTLS = func(i TLSInfo) {
		info = i
		if next != nil {
			next(i)
		}
	}
	c, deadline, err := r.open(ctx, "")
	if err != nil {
		return info, err
	}
	defer c.Close()
	// TLS is up and checked, which is all a probe asks. A failed QUIT
	// says nothing about that.
	quit(c.Client, deadline)
	return info, nil
}

// open dials the relay, greets it and has TLS up and checked. Nothing is
// sent over the connection before TLS: the login and the mail go only
// through the encrypted channel, and a relay that does not offer STARTTLS
// is refused rather than used in plain text.
func (r Relay) open(ctx context.Context, from string) (*client, func(time.Duration), error) {
	addr := net.JoinHostPort(r.Host, r.Port)
	tlsCfg := r.tlsConfig()
	dial := r.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, LocalAddr: r.localAddr()}
		if r.PublicOnly {
			d.Control = safenet.PublicOnly
		}
		dial = d.DialContext
	}
	conn, err := dial(ctx, r.network(), addr)
	if err == nil && r.implicitTLS() {
		tc := tls.Client(conn, tlsCfg)
		hctx, cancel := context.WithTimeout(ctx, commandTimeout)
		err = tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			conn.Close()
			err = TLSError{err}
		}
		conn = tc
	}
	if err != nil {
		return nil, nil, fmt.Errorf("smtp dial: %w", err)
	}
	// deadline sets the time the next step may take. A TLS connection made
	// by StartTLS reads and writes through conn, so it follows too. A
	// negative d is the wait for the answer after the end of the data: the
	// server may have the message by then, so it gets its full -d whatever
	// the caller's deadline says (RFC 5321 section 4.5.3.2.6).
	deadline := func(d time.Duration) {
		if d < 0 {
			_ = conn.SetDeadline(time.Now().Add(-d))
			return
		}
		dl := time.Now().Add(d)
		if c, ok := ctx.Deadline(); ok && c.Before(dl) {
			dl = c
		}
		_ = conn.SetDeadline(dl)
	}
	deadline(commandTimeout)
	sc, err := smtp.NewClient(&replyLimit{Conn: conn}, r.Host)
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("smtp greeting: %w", err)
	}
	c := &client{Client: sc}
	// On port 465 net/smtp sees only the reply limit, not the *tls.Conn
	// under it, so client is told of the TLS, as after startTLS.
	if tc, ok := conn.(*tls.Conn); ok {
		c.tls = tc
	}
	c.upperKeywords()
	fail := func(err error) (*client, func(time.Duration), error) {
		c.Close()
		return nil, nil, err
	}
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
			return fail(fmt.Errorf("smtp hello: %w", err))
		}
	}
	if r.Plain {
		if r.Username != "" || r.implicitTLS() {
			return fail(errors.New("smtp: plain text is only for TLS reports, never with a login"))
		}
		return c, deadline, nil
	}
	if !r.implicitTLS() {
		deadline(commandTimeout)
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fail(ErrNoSTARTTLS)
		}
		if err := c.startTLS(ctx, conn, tlsCfg); err != nil {
			if r.RequirePQ {
				return fail(TLSError{fmt.Errorf("smtp starttls, post-quantum key exchange required: %w", err)})
			}
			return fail(TLSError{fmt.Errorf("smtp starttls: %w", err)})
		}
		// RFC 3207 section 4.2: what the server said before TLS is
		// forgotten, and EHLO is sent again inside TLS. Its answer is read
		// here, keywords in any case, whatever case the server used before.
		deadline(commandTimeout)
		if name == "" {
			name = "localhost" // what net/smtp says
		}
		if err := c.ehlo(name); err != nil {
			return fail(fmt.Errorf("smtp hello: %w", err))
		}
	}
	st, ok := c.TLSConnectionState()
	if !ok {
		return fail(errors.New("smtp: no TLS connection"))
	}
	if err := r.checkTLS(st); err != nil {
		return fail(TLSError{err})
	}
	return c, deadline, nil
}

// network is the dial network for IPFamily.
func (r Relay) network() string {
	switch r.IPFamily {
	case "ipv4":
		return "tcp4"
	case "ipv6":
		return "tcp6"
	}
	return "tcp"
}

// localAddr is SourceIP as a dialer's LocalAddr, nil when unset.
func (r Relay) localAddr() net.Addr {
	if r.SourceIP == nil {
		return nil
	}
	return &net.TCPAddr{IP: r.SourceIP}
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

// needsUTF8 reports whether the mail needs SMTPUTF8 (RFC 6531 section 3.4):
// an address in the envelope or a line of the header section, up to the
// first empty line, has a byte that is not ASCII. The body does not count,
// since 8BITMIME or a 7-bit encoding carries it.
func needsUTF8(from string, rcpts []string, data []byte) bool {
	if !ascii(from) {
		return true
	}
	for _, r := range rcpts {
		if !ascii(r) {
			return true
		}
	}
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i+1], data[i+1:]
		} else {
			data = nil
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return false // the end of the header section
		}
		if !ascii(string(line)) {
			return true
		}
	}
	return false
}

// sizeLimit reads the SIZE keyword of the EHLO answer (RFC 1870 section 4).
// ok is false when the server does not offer SIZE. A limit of 0 means the
// server names no fixed limit.
func sizeLimit(c *client) (limit int64, ok bool) {
	ok, param := c.Extension("SIZE")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(param), 10, 64)
	if err != nil || n < 0 {
		return 0, true
	}
	return n, true
}

// mailFrom sends MAIL FROM as net/smtp does, plus SIZE= when the server
// offers SIZE. net/smtp has no way to add a parameter of its own.
func mailFrom(c *client, from string, size int, sized, utf8 bool) error {
	if strings.ContainsAny(from, "\r\n") {
		return errors.New("smtp: a line must not contain CR or LF")
	}
	cmd := "MAIL FROM:<%s>"
	if ok, _ := c.Extension("8BITMIME"); ok {
		cmd += " BODY=8BITMIME"
	}
	if utf8 {
		cmd += " SMTPUTF8"
	}
	if sized {
		cmd += " SIZE=" + strconv.Itoa(size)
	}
	id, err := c.Text.Cmd(cmd, from)
	if err != nil {
		return err
	}
	c.Text.StartResponse(id)
	defer c.Text.EndResponse(id)
	_, _, err = c.Text.ReadResponse(250)
	return err
}

// client is a net/smtp client that reads EHLO keywords without regard to
// case, as RFC 5321 section 2.4 says they are. net/smtp keeps each keyword
// as the server wrote it and looks it up in upper case, so a server that
// offers "starttls" would look as if it did not offer it.
type client struct {
	*smtp.Client
	ext map[string]string // from ehlo, keywords upper-cased; nil uses net/smtp's
	// tls is the connection startTLS set up. net/smtp does not know of it,
	// since its own StartTLS reads the EHLO answer inside TLS itself, with
	// no way to read the keywords in any case or take a reply line that
	// is only a code.
	tls *tls.Conn
	// kw is the keyword reader under Text.R, which holds bytes too.
	kw *upperKeywords
}

// startTLS sends STARTTLS and has TLS up over conn (RFC 3207). The commands
// that follow go through the TLS connection, read as upperKeywords reads.
// The caller sends EHLO again.
func (c *client) startTLS(ctx context.Context, conn net.Conn, cfg *tls.Config) error {
	id, err := c.Text.Cmd("STARTTLS")
	if err != nil {
		return err
	}
	c.Text.StartResponse(id)
	_, _, err = c.Text.ReadResponse(220)
	c.Text.EndResponse(id)
	if err != nil {
		return err
	}
	// Bytes already read past the 220 came in plain text and would be
	// taken as answers inside TLS. This response injection is shown in
	// "Why TLS is better without STARTTLS" (Poddebniak et al., USENIX
	// Security 2021), which is the basis for this check. RFC 3207 section
	// 4.2 says to discard what the server said before TLS, which points the
	// same way. Stop here: no TLS on top of them and nothing more in plain
	// text.
	if n := c.buffered(); n > 0 {
		return fmt.Errorf("server sent %d bytes after its STARTTLS reply, before TLS", n)
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return err
	}
	c.tls = tc
	c.Text = textproto.NewConn(&replyLimit{Conn: tc})
	c.ext = map[string]string{} // nothing from before TLS counts
	c.upperKeywords()
	return nil
}

// TLSConnectionState returns the state of the TLS connection, made by
// startTLS or, on port 465, before net/smtp saw it.
func (c *client) TLSConnectionState() (tls.ConnectionState, bool) {
	if c.tls != nil {
		return c.tls.ConnectionState(), true
	}
	return c.Client.TLSConnectionState()
}

// Auth logs in. net/smtp lets PLAIN go only over a connection it knows to
// be TLS. After startTLS it does not know, so it is told.
func (c *client) Auth(a smtp.Auth) error {
	if c.tls != nil {
		a = tlsAuth{a}
	}
	return c.Client.Auth(a)
}

// tlsAuth tells the mechanism the connection is TLS. Only client.Auth uses
// it, once startTLS has TLS up.
type tlsAuth struct{ smtp.Auth }

func (a tlsAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	si := *s
	si.TLS = true
	return a.Auth.Start(&si)
}

// Extension reports whether the server offers the EHLO keyword name, in
// any case, and its parameters.
func (c *client) Extension(name string) (bool, string) {
	if c.ext == nil {
		return c.Client.Extension(name)
	}
	v, ok := c.ext[strings.ToUpper(name)]
	return ok, v
}

// upperKeywords makes the EHLO answers net/smtp reads from now on carry
// upper-case keywords, so its own table works. It does not reach past
// STARTTLS, where net/smtp reads through a new connection.
func (c *client) upperKeywords() *upperKeywords {
	u := newUpperKeywords(c.Text.R)
	c.Text.R = bufio.NewReader(u)
	c.kw = u
	return u
}

// buffered is the number of bytes read from the connection that no reply
// has taken yet, in Text.R and in the keyword reader under it.
func (c *client) buffered() int {
	n := c.Text.R.Buffered()
	if c.kw != nil {
		n += len(c.kw.pending) + c.kw.r.Buffered()
	}
	return n
}

// ehlo sends EHLO and keeps the keywords of the answer upper-cased.
func (c *client) ehlo(name string) error {
	id, err := c.Text.Cmd("EHLO %s", name)
	if err != nil {
		return err
	}
	c.Text.StartResponse(id)
	defer c.Text.EndResponse(id)
	_, msg, err := c.Text.ReadResponse(250)
	if err != nil {
		return err
	}
	ext := map[string]string{}
	lines := strings.Split(msg, "\n")
	for _, l := range lines[1:] { // the first line is the server's name
		k, v, _ := strings.Cut(l, " ")
		ext[strings.ToUpper(k)] = v
	}
	c.ext = ext
	return nil
}

// upperKeywords upper-cases the first word of each line after the first in
// a multi-line 250 answer: in an EHLO answer, the extension keyword.
// Parameters and every other line pass unchanged. A reply line that is only
// its code, such as "250", is allowed by RFC 5321 section 4.2 and ends the
// answer. net/textproto refuses such a line, so a space is added to it.
type upperKeywords struct {
	r       *bufio.Reader
	pending []byte
	start   bool // the next line starts an answer
	mid     bool // the last read ended inside a line
}

func newUpperKeywords(r io.Reader) *upperKeywords {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	return &upperKeywords{r: br, start: true}
}

func (u *upperKeywords) Read(p []byte) (int, error) {
	if len(u.pending) == 0 {
		line, err := u.r.ReadSlice('\n')
		if len(line) == 0 {
			return 0, err
		}
		line = slices.Clone(line)
		if !u.mid {
			if len(line) >= 4 && string(line[:3]) == "250" && !u.start {
				for i := 4; i < len(line) && line[i] != ' ' && line[i] != '\r' && line[i] != '\n'; i++ {
					if 'a' <= line[i] && line[i] <= 'z' {
						line[i] -= 'a' - 'A'
					}
				}
			}
			if codeOnly(line) {
				line = slices.Insert(line, 3, ' ')
			}
			// "250-" goes on. "250 " or a bare "250" ends the answer.
			u.start = len(line) < 4 || line[3] != '-'
		}
		u.mid = line[len(line)-1] != '\n'
		u.pending = line
		if err != nil && err != bufio.ErrBufferFull {
			n := copy(p, u.pending)
			u.pending = u.pending[n:]
			if len(u.pending) == 0 {
				return n, err
			}
			return n, nil
		}
	}
	n := copy(p, u.pending)
	u.pending = u.pending[n:]
	return n, nil
}

// codeOnly reports whether line is a whole reply line with a three-digit
// code and nothing else.
func codeOnly(line []byte) bool {
	rest := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
	if len(rest) != 3 || len(rest) == len(line) {
		return false
	}
	for _, b := range rest {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}

// Reply limits. RFC 5321 section 4.5.3.1.5 sets 512 octets for a reply
// line, and a reply of a few lines is all any command gets. The limits
// leave room for servers that go past 512 and stop a hostile one from
// filling memory: net/textproto reads a line of any length.
const (
	maxReplyLine = 4096
	maxReply     = 64 << 10
)

// ErrLongReply is a server answer past the reply limits.
var ErrLongReply = errors.New("smtp: the server's answer is longer than any SMTP reply")

// replyLimit is the text side of an SMTP session. It fails a read once a
// line passes maxReplyLine or the bytes read since the last command pass
// maxReply. Only plain text goes through it: TLS reads the bare
// connection underneath.
type replyLimit struct {
	net.Conn
	line, total int
}

func (l *replyLimit) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	l.total += n
	for _, b := range p[:n] {
		if b == '\n' {
			l.line = 0
			continue
		}
		l.line++
		if l.line > maxReplyLine {
			return 0, ErrLongReply
		}
	}
	if l.total > maxReply {
		return 0, ErrLongReply
	}
	return n, err
}

func (l *replyLimit) Write(p []byte) (int, error) {
	l.total = 0
	return l.Conn.Write(p)
}
