package mailhost

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is the mail hosting mode's settings. Every one comes from an
// ALIASZERO_MAILHOST_* or ALIASZERO_STALWART_* variable.
type Config struct {
	Enabled      bool
	StalwartURL  string
	StalwartUser string // empty: the secret is a Stalwart API key
	SecretFile   string
	Listen       string // the customer panel, normally behind a reverse proxy
	DBPath       string
	PublicURL    string // the panel's address as customers see it, for their links
	MaxDomains   int
	MaxMailboxes int
	QuotaMB      int64
	SendsPerHour int // recipients one mailbox may send to in an hour
	// RelayLogin is ALIASZERO_SMTP_USERNAME when ALIASZERO_SMTP_HOST is set:
	// the mailbox the relay sends through, if that is this Stalwart server.
	RelayLogin string
}

// LoadConfig reads the settings. When ALIASZERO_MAILHOST is unset or off it
// returns Enabled false and checks nothing else, so the mode costs nothing
// when it isn't used. relayDB is the relay's database path; the mail hosting
// database goes next to it by default.
func LoadConfig(getenv func(string) string, relayDB string) (Config, error) {
	get := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	var c Config
	switch get("ALIASZERO_MAILHOST", "off") {
	case "off":
		return c, nil
	case "stalwart":
		c.Enabled = true
	default:
		return c, errors.New("ALIASZERO_MAILHOST must be off or stalwart")
	}
	var errs []error
	c.StalwartURL = get("ALIASZERO_STALWART_URL", "")
	if c.StalwartURL == "" {
		errs = append(errs, errors.New("ALIASZERO_MAILHOST=stalwart needs ALIASZERO_STALWART_URL, the Stalwart server's address"))
	} else if err := CheckURL(c.StalwartURL); err != nil {
		errs = append(errs, fmt.Errorf("ALIASZERO_STALWART_URL %v", err))
	}
	c.StalwartUser = get("ALIASZERO_STALWART_USER", "")
	c.SecretFile = get("ALIASZERO_STALWART_SECRET_FILE", "")
	if c.SecretFile == "" || !filepath.IsAbs(c.SecretFile) {
		errs = append(errs, errors.New("ALIASZERO_STALWART_SECRET_FILE must be the full path of a file holding the Stalwart API key or admin password"))
	}
	c.Listen = get("ALIASZERO_MAILHOST_LISTEN", "127.0.0.1:8091")
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		errs = append(errs, errors.New("ALIASZERO_MAILHOST_LISTEN must be host:port, such as 127.0.0.1:8091"))
	}
	c.DBPath = get("ALIASZERO_MAILHOST_DB", filepath.Join(filepath.Dir(relayDB), "mailhost.db"))
	c.PublicURL = strings.TrimRight(get("ALIASZERO_MAILHOST_PUBLIC_URL", ""), "/")
	if u, err := url.Parse(c.PublicURL); c.PublicURL == "" || err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, errors.New("ALIASZERO_MAILHOST_PUBLIC_URL must be the panel's https address, such as https://mail.example.com"))
	}
	num := func(k, def string, dst *int) {
		n, err := strconv.Atoi(get(k, def))
		if err != nil || n < 1 {
			errs = append(errs, fmt.Errorf("%s must be a whole number, at least 1", k))
			return
		}
		*dst = n
	}
	num("ALIASZERO_MAILHOST_MAX_DOMAINS", "1", &c.MaxDomains)
	num("ALIASZERO_MAILHOST_MAX_MAILBOXES", "5", &c.MaxMailboxes)
	var q int
	num("ALIASZERO_MAILHOST_QUOTA_MB", "1024", &q)
	c.QuotaMB = int64(q)
	num("ALIASZERO_MAILHOST_SENDS_PER_HOUR", "20", &c.SendsPerHour)
	if get("ALIASZERO_SMTP_HOST", "") != "" {
		c.RelayLogin = get("ALIASZERO_SMTP_USERNAME", "")
	}
	return c, errors.Join(errs...)
}

// Secret reads the Stalwart secret from its file.
func (c Config) Secret() (string, error) {
	b, err := os.ReadFile(c.SecretFile)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("the Stalwart secret file is empty")
	}
	return s, nil
}

// Backend builds the Stalwart client.
func (c Config) Backend() (*Stalwart, error) {
	secret, err := c.Secret()
	if err != nil {
		return nil, err
	}
	return &Stalwart{URL: c.StalwartURL, User: c.StalwartUser, Secret: secret, RelayLogin: c.RelayLogin}, nil
}
