package aliaszero

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Version is the client version sent in the User-Agent header.
const Version = "2.2.4"

// Error is returned for every failure the relay or the network reports. Use
// errors.Is with the Err* values to tell the kinds apart.
type Error struct {
	Kind       error  // one of ErrRejected, ErrAuth, ErrBadRequest, ErrTemporary
	HTTPStatus int    // 0 when the relay was not reached
	Reason     string // the relay's own words, or the network error
}

func (e *Error) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("aliaszero: %v (HTTP %d): %s", e.Kind, e.HTTPStatus, e.Reason)
	}
	return fmt.Sprintf("aliaszero: %v: %s", e.Kind, e.Reason)
}

// Unwrap lets errors.Is match the kind.
func (e *Error) Unwrap() error { return e.Kind }

var (
	// ErrRejected: the relay refused the message for good (HTTP 413 or 422). Don't retry.
	ErrRejected = errors.New("rejected")
	// ErrAuth: wrong secret, or the clocks differ by more than five minutes (HTTP 401).
	ErrAuth = errors.New("not authorized")
	// ErrBadRequest: the request was malformed (HTTP 400).
	ErrBadRequest = errors.New("bad request")
	// ErrTemporary: network failure, timeout or a 5xx. Safe to retry later.
	ErrTemporary = errors.New("temporary failure")
)

// ValidationError means the contact input failed the checks. Nothing was sent.
type ValidationError struct {
	Errors map[string]string // field name to a message for the visitor
}

func (e *ValidationError) Error() string { return "aliaszero: contact input is not valid" }

// Config sets up a Client.
type Config struct {
	// Endpoint is the relay's POST /inbound URL, for example
	// http://127.0.0.1:8090/inbound on the same host.
	Endpoint string
	// Secret is ALIASZERO_SECRET, at least 32 characters.
	Secret string
	// SupportAddress is where contact form mail goes, for example support@example.com.
	SupportAddress string
	// HTTPClient defaults to a client with a 30 second timeout.
	HTTPClient *http.Client
	// HealthURL defaults to the Endpoint with /inbound replaced by /healthz.
	HealthURL string
	// Logger gets the plain-http warning. It defaults to slog.Default().
	Logger *slog.Logger
	// Now is the clock used for the signature timestamp. It defaults to time.Now.
	Now func() time.Time
}

// Client signs and posts messages to AliasZero. It is safe for concurrent use.
// Keep it on the server: it holds the secret.
type Client struct {
	endpoint, secret, support, health string
	http                              *http.Client
	now                               func() time.Time
}

// PlainHTTPWarning explains the risk of http:// to a host other than this
// machine, or returns "" when there is none. It only warns, because a private
// network between two containers can be fine.
func PlainHTTPWarning(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" {
		return ""
	}
	host := u.Hostname()
	if host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.") {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	return fmt.Sprintf("AliasZero: %s is reached over plain http, so the message travels unencrypted. Use https:// unless this is a private network you control.", u.Host)
}

// New checks the Config and returns a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("aliaszero: Endpoint is required")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("aliaszero: Endpoint must be an http or https URL")
	}
	if len(cfg.Secret) < 32 {
		return nil, errors.New("aliaszero: Secret must be at least 32 characters, the same rule the server uses")
	}
	if w := PlainHTTPWarning(cfg.Endpoint); w != "" {
		lg := cfg.Logger
		if lg == nil {
			lg = slog.Default()
		}
		lg.Warn(w)
	}
	c := &Client{endpoint: cfg.Endpoint, secret: cfg.Secret, support: cfg.SupportAddress,
		health: cfg.HealthURL, http: cfg.HTTPClient, now: cfg.Now}
	if c.http == nil {
		c.http = &http.Client{Timeout: 30 * time.Second}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.health == "" && strings.HasSuffix(strings.TrimRight(c.endpoint, "/"), "/inbound") {
		c.health = strings.TrimSuffix(strings.TrimRight(c.endpoint, "/"), "/inbound") + "/healthz"
	}
	return c, nil
}

// String never prints the secret.
func (c *Client) String() string {
	return fmt.Sprintf("aliaszero.Client{endpoint: %q, support: %q}", c.endpoint, c.support)
}

// Send posts one raw RFC 5322 message, signed, for delivery to the support
// address to. It returns the relay's status: "forwarded", "replied",
// "dropped", or "duplicate" when the same signed post was already handled.
func (c *Client) Send(ctx context.Context, raw []byte, to, envelopeFrom string) (string, error) {
	ts := strconv.FormatInt(c.now().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(raw))
	if err != nil {
		return "", &Error{Kind: ErrBadRequest, Reason: err.Error()}
	}
	req.Header.Set("Content-Type", "message/rfc822")
	req.Header.Set("User-Agent", "aliaszero-go/"+Version)
	req.Header.Set("X-AliasZero-Timestamp", ts)
	req.Header.Set("X-AliasZero-From", envelopeFrom)
	req.Header.Set("X-AliasZero-To", to)
	req.Header.Set("X-AliasZero-Signature", Sign(c.secret, ts, envelopeFrom, to, raw))

	res, err := c.http.Do(req)
	if err != nil {
		return "", &Error{Kind: ErrTemporary, Reason: "AliasZero unreachable: " + err.Error()}
	}
	defer res.Body.Close()
	text, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	var data struct{ Status, Reject, Error string }
	_ = json.Unmarshal(text, &data)

	if res.StatusCode >= 200 && res.StatusCode < 300 {
		switch data.Status {
		case "forwarded", "replied", "dropped", "duplicate":
			return data.Status, nil
		}
	}
	why := data.Reject
	if why == "" {
		why = data.Error
	}
	if why == "" {
		why = "HTTP " + strconv.Itoa(res.StatusCode)
	}
	e := &Error{HTTPStatus: res.StatusCode, Reason: why}
	switch res.StatusCode {
	case http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		e.Kind = ErrRejected
	case http.StatusUnauthorized:
		e.Kind = ErrAuth
	case http.StatusBadRequest:
		e.Kind = ErrBadRequest
	default:
		e.Kind = ErrTemporary
	}
	return "", e
}

// SubmitOptions changes one SubmitContact call.
type SubmitOptions struct {
	To             string // overrides Config.SupportAddress
	DefaultSubject string // used when the form has no subject
}

// SubmitResult is what SubmitContact did.
type SubmitResult struct {
	Status    string // the relay's status, or "ignored" when the honeypot was filled
	MessageID string // empty when nothing was sent
}

// SubmitContact cleans and checks contact form input, builds the message and
// sends it. A filled honeypot returns Status "ignored" and sends nothing. Bad
// input returns a *ValidationError.
func (c *Client) SubmitContact(ctx context.Context, in Contact, o SubmitOptions) (SubmitResult, error) {
	ct := in.Clean()
	if ct.Website != "" {
		return SubmitResult{Status: "ignored"}, nil
	}
	to := o.To
	if to == "" {
		to = c.support
	}
	errs := ct.Errors()
	// The relay takes mail from its own domain for its own, so a visitor
	// who types an address there would never be heard. This message wins
	// over the others for the email field, also for "x@support.domain."
	if to != "" && domainOfAddr(ct.Email) != "" && domainOfAddr(ct.Email) == domainOfAddr(to) {
		if errs == nil {
			errs = map[string]string{}
		}
		errs["email"] = OwnAddressError
	}
	if errs != nil {
		return SubmitResult{}, &ValidationError{Errors: errs}
	}
	if to == "" {
		return SubmitResult{}, errors.New("aliaszero: no support address: set Config.SupportAddress or SubmitOptions.To")
	}
	m := BuildContactMessage(ct, BuildOptions{To: to, DefaultSubject: o.DefaultSubject, Date: c.now()})
	status, err := c.Send(ctx, m.Raw, m.EnvelopeTo, m.EnvelopeFrom)
	if err != nil {
		return SubmitResult{}, err
	}
	return SubmitResult{Status: status, MessageID: m.MessageID}, nil
}

// Health reports whether GET /healthz answers "ok". The relay answers it
// only on its own host.
func (c *Client) Health(ctx context.Context) bool {
	if c.health == "" {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.health, nil)
	if err != nil {
		return false
	}
	res, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64))
	return res.StatusCode == http.StatusOK && strings.TrimSpace(string(b)) == "ok"
}

// OwnAddressError is the message for a contact form sender on the support
// address's own domain. It matches the other clients.
const OwnAddressError = "Please enter your own email address."

// domainOfAddr is the domain of addr ("Name <a@b>" too), lower case,
// without a final dot.
func domainOfAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if i := strings.LastIndexByte(addr, '<'); i >= 0 && strings.HasSuffix(addr, ">") {
		addr = addr[i+1 : len(addr)-1]
	}
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return ""
	}
	return strings.TrimSuffix(asciiLower(addr[at+1:]), ".")
}
