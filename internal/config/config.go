// Package config reads aliaszero settings from environment variables, the same
// way example.com does (an EnvironmentFile for systemd).
package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/dnslist"
	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
	"github.com/AlveeeRahman/AliasZero/internal/spam"
	"github.com/AlveeeRahman/AliasZero/internal/webhook"
)

// Config is everything aliaszero needs.
type Config struct {
	Listen string
	DBPath string
	Secret string
	// Retired lists settings this version no longer reads that are still
	// set, so aliaszero doctor can say they can be removed.
	Retired []string
	Domain  string
	// MoreDomains are other domains served by the same install, from
	// ALIASZERO_MORE_DOMAINS. Support addresses may be on any of them.
	MoreDomains []string
	Aliases     []*mail.Address
	Owners      []string
	OwnerNames  []string
	ForwardTo   string
	// Inboxes give single support addresses a mailbox of their own, from
	// ALIASZERO_ALIAS_INBOXES. Addresses not listed use ForwardTo and Owners.
	Inboxes     []Inbox
	ReplyPrefix string
	RequireDKIM bool
	// AllowUnsignedTo accepts owner replies whose DKIM signature does not
	// cover To. See internal/relay.
	AllowUnsignedTo bool
	// AllowOutlook accepts Outlook.com and Microsoft 365 replies, which have
	// no signed To, when Microsoft made the signature. On by default.
	AllowOutlook bool
	// OutlookStart is confirm or refuse: what happens to an owner's mail
	// to a start address whose signature does not cover To. See
	// internal/relay.
	OutlookStart string
	// ConfirmDailyLimit caps the confirmation notes sent in 24 hours. 0
	// turns the cap off.
	ConfirmDailyLimit int
	Keep              time.Duration

	// SpamURL is a self-hosted rspamd, from ALIASZERO_SPAM_URL. Empty turns
	// spam scoring off. SpamAction is label or reject.
	SpamURL    string
	SpamAction string
	// SpamSenderIP, from ALIASZERO_SPAM_SENDER_IP (off by default), gives
	// rspamd the sending server's IP and HELO from Cloudflare's Received line.
	SpamSenderIP bool
	// SpamSpamhaus, from ALIASZERO_SPAM_SPAMHAUS (on by default since
	// 2.1.0), lets rspamd's Spamhaus rules run. Off, the relay asks rspamd to
	// skip them. Spamhaus's free lists are for non-commercial, low-volume use.
	SpamSpamhaus bool
	// DMARCAction is what happens to customer mail whose From domain failed
	// DMARC, from ALIASZERO_DMARC_ACTION: label, hold or reject.
	DMARCAction string
	// Shield, from ALIASZERO_SHIELD, is off (default), watch or on.
	// ShieldKeepImages comes from ALIASZERO_SHIELD_IMAGES: block (default)
	// or keep. See internal/shield.
	Shield           string
	ShieldKeepImages bool
	// ScanRoomCmd, from ALIASZERO_SCANROOM_CMD, leads to the scan machine
	// that turns documents into pictures. See scanroom/.
	ScanRoomCmd string
	// MetricsToken turns on GET /metrics for requests that send it as a
	// bearer token, from ALIASZERO_METRICS_TOKEN. Empty turns it off.
	MetricsToken string
	// EventsService, from ALIASZERO_EVENTS_SERVICE, turns on POST
	// /events/{service} for one mail provider's delivery webhooks: resend,
	// postmark, mailgun or sendgrid. Empty, the default, turns it off.
	// EventsPassword, from ALIASZERO_EVENTS_PASSWORD, is the Basic auth
	// password every webhook request must carry. EventsSigningKey, from
	// ALIASZERO_EVENTS_SIGNING_KEY, is the provider's signing or
	// verification key. See internal/webhook.
	EventsService, EventsPassword, EventsSigningKey string
	// TrustedProxies, from ALIASZERO_TRUSTED_PROXIES, are the proxies
	// whose X-Forwarded-For header names the client for the limits per
	// source on the HTTP side, such as 127.0.0.1 for Caddy on this host.
	// Empty by default: then no forwarded header is read, and requests
	// from this host are not limited.
	TrustedProxies []netip.Prefix
	// ReplyCc keeps the other people a customer wrote to with the
	// conversation, so the owner's replies reach them too, from
	// ALIASZERO_REPLY_CC (on or off, default off).
	ReplyCc bool

	// DataKey is the key ring that seals customer data in the database,
	// given in the settings: 64 hex characters (a 1.x key) or a version 2
	// ring. DataKeyFile is a file to read it from. Both are optional. When
	// neither is set, internal/keystore looks in the systemd credential,
	// /etc/aliaszero/data.key and the 1.x place next to the database.
	DataKey     string
	DataKeyFile string

	// RecoveryPublicKey is the path of the offline recovery key's public
	// half (aliaszero key recovery-new). With it set the service keeps a
	// sealed recovery copy of the key ring and writes backups.
	RecoveryPublicKey string
	// BackupDir is where backups go, BackupEvery how often (0 turns them
	// off) and BackupKeep how many are kept.
	BackupDir   string
	BackupEvery time.Duration
	BackupKeep  int
	// QueueFirstRetry, QueueMaxRetryGap and QueueGiveUp set the retry
	// timing of the outgoing queue in direct mode (RFC 5321 section
	// 4.5.4.1 asks for them to be settings).
	QueueFirstRetry  time.Duration
	QueueMaxRetryGap time.Duration
	QueueGiveUp      time.Duration
	// LeakPolicy is rewrite, block or off. See internal/relay.
	LeakPolicy string
	// RatePerHour caps new messages from one customer address per hour.
	RatePerHour int
	// DomainRatePerHour and DMARCFailRatePerHour cap forwarded messages per
	// hour from one envelope sender domain, all of them and those that
	// failed DMARC.
	DomainRatePerHour    int
	DMARCFailRatePerHour int
	// DailySendLimit caps what the relay sends in 24 hours: forwards of
	// customer mail and the owner's replies and starts share one total, with
	// a small part kept for the owner's replies. 0 turns the cap off.
	DailySendLimit int
	// SenderNotice shows the customer's real address, and an Unverified
	// label when Cloudflare's DMARC check failed, in the forward's From name.
	SenderNotice bool
	// PGP is the switch for all encryption. Off by default. With it off,
	// PGPOwnerKey and PGPWKD do nothing.
	PGP bool
	// PGPOwnerKey is a file with the owner's public key. When set, forwards
	// are encrypted to it.
	PGPOwnerKey string
	// PGPInboxKeys maps a mailbox that gets forwards to a file with that
	// mailbox's public key, from ALIASZERO_PGP_INBOX_KEYS. A key belongs to
	// one mailbox: forwards are only ever encrypted to the key of the
	// mailbox they go to. PGPOwnerKey is the key of ForwardTo.
	PGPInboxKeys map[string]string
	// PGPWKD looks up customers' keys in their Web Key Directory and
	// encrypts replies to them. A failed lookup only warns.
	PGPWKD bool
	// PGPRelayKey gives the relay its own OpenPGP key, published in a Web Key
	// Directory for each alias and reply address, so mail encrypted to those
	// addresses can be opened, cleaned and passed on.
	PGPRelayKey bool
	// PGPRotate is how long each encryption subkey of the relay key is
	// used. Its secret part is deleted the same length of time after it
	// expires.
	PGPRotate time.Duration
	// PGPReplyFallback is plain or refuse: what to do with a reply that
	// arrived encrypted when the customer has no known key.
	PGPReplyFallback string
	// EncryptedReplies is refuse or pass: what to do with an encrypted reply
	// the relay can't open.
	EncryptedReplies string

	// Send is how mail leaves, from ALIASZERO_SEND. relay hands each mail to
	// the SMTP account in ALIASZERO_SMTP_HOST (such as Resend), as 1.x did.
	// direct delivers each mail to the recipient's own mail servers on port
	// 25, signed with AliasZero's own DKIM key, from this server or through
	// an exit server (internal/directsend). auto, the default, uses whichever
	// is set up: with both, direct when port 25 answers at start, and the
	// SMTP relay when it does not.
	Send string
	// SMTPHost, SMTPPort, SMTPUsername and SMTPPassword are the outgoing
	// SMTP account used when Send is relay.
	SMTPHost, SMTPPort, SMTPUsername, SMTPPassword string
	// SMTPRequirePQ is ALIASZERO_SMTP_PQ=require: send to the SMTP relay
	// only over TLS 1.3 with a hybrid post-quantum key exchange.
	SMTPRequirePQ bool
	// DKIMKey is the private key file that signs direct deliveries, from
	// ALIASZERO_DKIM_KEY, published at DKIMSelector._domainkey.DOMAIN.
	DKIMKey, DKIMSelector string
	// DKIMKeyNext and DKIMSelectorNext are ALIASZERO_DKIM_KEY_NEXT and
	// ALIASZERO_DKIM_SELECTOR_NEXT: the key a rotation moves to. While both
	// are set, each mail carries a second DKIM signature made with it
	// (RFC 6376 section 4.2 lets a signer add more than one), so mail
	// verifies under either selector during the switch. Empty is off.
	DKIMKeyNext, DKIMSelectorNext string
	// DirectTLS is verify or encrypt, from ALIASZERO_DIRECT_TLS. See
	// internal/directsend.
	DirectTLS string
	// EHLOName is the name AliasZero gives in EHLO, from ALIASZERO_EHLO_NAME,
	// ALIASZERO_DOMAIN by default. It should be the PTR name of the IP the
	// mail leaves from.
	EHLOName string
	// SOCKS5 is ALIASZERO_SOCKS5: a SOCKS5 proxy (host:port, or
	// socks5://user:password@host:port) that outgoing port 25 connections
	// go through. Empty dials directly.
	SOCKS5 string
	// DirectIPFamily is ALIASZERO_DIRECT_IP_FAMILY: ipv4 or ipv6 holds
	// direct delivery to that family, empty uses either. DirectSourceIP is
	// ALIASZERO_DIRECT_SOURCE_IP, the local address direct delivery leaves
	// from, empty for the system's choice. Each sending IP needs reverse DNS
	// naming EHLOName, so a host with more than one can pick the one set up.
	DirectIPFamily, DirectSourceIP string
	// ExitIPs is ALIASZERO_EXIT_IP: the public IPs that outgoing mail
	// leaves from, when they are not the EHLO name's own addresses (an exit
	// server, or a NAT). doctor checks their reverse DNS. Empty is none.
	ExitIPs []string
	// DANEResolver is ALIASZERO_DANE_RESOLVER: a local DNSSEC-validating
	// resolver (host:port) used to check DANE TLSA records, or a comma list
	// of up to three, asked in order when one is down. Empty is off.
	// An address off this machine is refused unless
	// ALIASZERO_DANE_RESOLVER_REMOTE is on.
	DANEResolver string
	// TLSRPT is ALIASZERO_TLSRPT, off by default: with direct sending, send
	// SMTP TLS Reporting reports (RFC 8460) once a day to recipient domains
	// that ask for them in a _smtp._tls TXT record.
	TLSRPT bool
	// TLSRPTContact is ALIASZERO_TLSRPT_CONTACT, the contact-info in each
	// report. Empty uses the reports' own From address.
	TLSRPTContact string

	// Line is ALIASZERO_LINE: off, prefer or require. With prefer, mail to
	// a configured peer goes over QUIC and falls back to SMTP for the
	// reasons in docs/V2-LINE.md. With require it never falls back.
	Line string
	// LineRequirePQ is ALIASZERO_LINE_PQ, require by default: Line accepts
	// only a hybrid post-quantum key exchange.
	LineRequirePQ bool
	// LineFallbackAny is ALIASZERO_LINE_FALLBACK=any. By default
	// (protected) a prefer-mode fallback to SMTP happens only when the peer's
	// domain makes senders use TLS, with MTA-STS in enforce mode or DANE.
	LineFallbackAny bool
	// LineListen is ALIASZERO_LINE_LISTEN, the UDP address to receive Line
	// mail on. Empty means this instance only sends.
	LineListen string
	// LineKey is ALIASZERO_LINE_KEY, the file with this instance's Line key.
	LineKey string
	// LinePeers is ALIASZERO_LINE_PEERS, parsed: other AliasZero instances
	// by mail domain.
	LinePeers map[string]line.Peer
	// LineClients is ALIASZERO_LINE_CLIENTS, parsed: pin to client name.
	LineClients map[string]string

	// LineAuto is true when ALIASZERO_LINE and ALIASZERO_PIPE were both left
	// unset. Since 2.1.0 that means Line prefer and the owner pipe on, so mail
	// to a domain that publishes AliasZero records goes over Line, checked
	// through DNS (part A) and sealed (part B), and all other mail takes the
	// normal path. The Line key is made on first start if it is missing, and
	// a setup problem turns both off with a warning instead of stopping serve.
	LineAuto bool
	// LineAutoOff says why the automatic Line stayed off, when it did.
	LineAutoOff string

	// Pipe is ALIASZERO_PIPE=on: the owner pipe (docs/V2-OWNER-PIPE.md).
	// This instance publishes its Line key and sealing keys, seals mail to
	// other owners who publish theirs, and opens sealed mail sent to it.
	Pipe bool
	// SafeCopy is ALIASZERO_SAFE_COPY: off (the default), dir, post or both.
	// With dir, mail AliasZero could not deliver is kept as a sealed copy in
	// SafeDir. both also posts each copy to SafeURL. post posts it and
	// removes the local file once the endpoint took it.
	// Copies are sealed to the offline recovery key, so it needs
	// ALIASZERO_RECOVERY_PUBLIC_KEY.
	SafeCopy string
	// SafeDir is ALIASZERO_SAFE_DIR, by default safe next to the database.
	SafeDir string
	// SafeURL is ALIASZERO_SAFE_URL, the owner's own https endpoint, and
	// SafeSecret ALIASZERO_SAFE_SECRET, its Standard Webhooks secret
	// (whsec_ and base64). SafeURLPrivate (ALIASZERO_SAFE_URL_PRIVATE=on)
	// lets the URL lead to a private or loopback address.
	SafeURL        string
	SafeSecret     string
	SafeURLPrivate bool
	// SafeDays is ALIASZERO_SAFE_DAYS, how long a copy is kept, and
	// SafeMaxMB ALIASZERO_SAFE_MAX_MB, how much the copies may take on
	// this server.
	SafeDays  int
	SafeMaxMB int
	// PipeDir is ALIASZERO_PIPE_DIR, where the sealing keys and the policy
	// file live. By default the pipe folder next to the database.
	PipeDir string
	// PipeResolver is ALIASZERO_PIPE_RESOLVER, a DNSSEC validating
	// resolver (host:port) for DANE, or a comma list of up to three. Empty
	// uses the resolvers on this host from /etc/resolv.conf if there are
	// any, and otherwise DANE is off.
	PipeResolver string
}

// Inbox is one ALIASZERO_ALIAS_INBOXES entry: customer mail to Alias goes to
// Owners[0], and only Owners may answer as Alias.
type Inbox struct {
	Alias  string
	Owners []string
}

// Load reads the environment. getenv is os.Getenv outside tests.
func Load(getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	get := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	var errs []error
	c := Config{
		Listen:      get("ALIASZERO_LISTEN", "127.0.0.1:8090"),
		DBPath:      get("ALIASZERO_DB_PATH", "aliaszero.db"),
		Secret:      get("ALIASZERO_SECRET", ""),
		Domain:      strings.ToLower(get("ALIASZERO_DOMAIN", "")),
		ReplyPrefix: strings.ToLower(get("ALIASZERO_REPLY_PREFIX", "reply+")),

		SMTPHost:     get("ALIASZERO_SMTP_HOST", ""),
		SMTPPort:     get("ALIASZERO_SMTP_PORT", "587"),
		SMTPUsername: get("ALIASZERO_SMTP_USERNAME", ""),
		SMTPPassword: get("ALIASZERO_SMTP_PASSWORD", ""),
	}
	// Settings from earlier 2.0 builds that change nothing now. They are
	// ignored, not refused.
	for _, k := range []string{"ALIASZERO_EVENTS_SECRET", "ALIASZERO_SMTP_IDEMPOTENCY"} {
		if get(k, "") != "" {
			c.Retired = append(c.Retired, k)
		}
	}
	if len(c.Secret) < 32 {
		errs = append(errs, errors.New("ALIASZERO_SECRET must be at least 32 characters (openssl rand -hex 32)"))
	}
	if c.Domain == "" {
		errs = append(errs, errors.New("ALIASZERO_DOMAIN must be set, for example example.com"))
	}
	for _, v := range strings.Split(get("ALIASZERO_MORE_DOMAINS", ""), ",") {
		if v = strings.ToLower(strings.TrimSpace(v)); v == "" {
			continue
		}
		switch {
		case !domainName(v):
			errs = append(errs, fmt.Errorf("ALIASZERO_MORE_DOMAINS entry %q is not a domain such as example.org", v))
		case v == c.Domain || contains(c.MoreDomains, v):
			errs = append(errs, fmt.Errorf("ALIASZERO_MORE_DOMAINS lists %s twice or repeats ALIASZERO_DOMAIN", v))
		default:
			c.MoreDomains = append(c.MoreDomains, v)
		}
	}
	c.Send = strings.ToLower(get("ALIASZERO_SEND", "auto"))
	c.DKIMKey = get("ALIASZERO_DKIM_KEY", "")
	c.DKIMSelector = strings.ToLower(get("ALIASZERO_DKIM_SELECTOR", "aliaszero"))
	c.DKIMKeyNext = get("ALIASZERO_DKIM_KEY_NEXT", "")
	c.DKIMSelectorNext = strings.ToLower(get("ALIASZERO_DKIM_SELECTOR_NEXT", ""))
	switch {
	case (c.DKIMKeyNext == "") != (c.DKIMSelectorNext == ""):
		errs = append(errs, errors.New("ALIASZERO_DKIM_KEY_NEXT and ALIASZERO_DKIM_SELECTOR_NEXT go together: set both to sign with a second key during a rotation, or neither"))
	case c.DKIMKeyNext == "":
	case c.DKIMKey == "":
		errs = append(errs, errors.New("ALIASZERO_DKIM_KEY_NEXT needs ALIASZERO_DKIM_KEY, the key it rotates from"))
	case !dkimSelector(c.DKIMSelectorNext):
		errs = append(errs, errors.New("ALIASZERO_DKIM_SELECTOR_NEXT must be letters, digits and hyphens, such as aliaszero-202612"))
	case c.DKIMSelectorNext == c.DKIMSelector:
		errs = append(errs, errors.New("ALIASZERO_DKIM_SELECTOR_NEXT must differ from ALIASZERO_DKIM_SELECTOR, so the old record stays in DNS while mail signed with it is still in flight"))
	case c.DKIMKeyNext == c.DKIMKey:
		errs = append(errs, errors.New("ALIASZERO_DKIM_KEY_NEXT must be a new key file, not ALIASZERO_DKIM_KEY"))
	}
	c.DirectTLS = strings.ToLower(get("ALIASZERO_DIRECT_TLS", "verify"))
	c.EHLOName = strings.ToLower(strings.TrimSuffix(get("ALIASZERO_EHLO_NAME", c.Domain), "."))
	if c.EHLOName != "" && !domainName(c.EHLOName) {
		errs = append(errs, errors.New("ALIASZERO_EHLO_NAME must be a host name such as out.example.com"))
	}
	c.SOCKS5 = get("ALIASZERO_SOCKS5", "")
	if c.SOCKS5 != "" {
		if _, _, err := SOCKS5Parts(c.SOCKS5); err != nil {
			errs = append(errs, fmt.Errorf("ALIASZERO_SOCKS5: %w", err))
		}
	}
	for _, v := range strings.Split(get("ALIASZERO_EXIT_IP", ""), ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		ip := net.ParseIP(v)
		if ip == nil {
			errs = append(errs, fmt.Errorf("ALIASZERO_EXIT_IP: %q is not an IP address", v))
			continue
		}
		c.ExitIPs = append(c.ExitIPs, ip.String())
	}
	c.DANEResolver = get("ALIASZERO_DANE_RESOLVER", "")
	errs = append(errs, checkResolver(get, "ALIASZERO_DANE_RESOLVER", c.DANEResolver)...)
	switch v := strings.ToLower(get("ALIASZERO_TLSRPT", "off")); v {
	case "on", "true", "1", "yes":
		c.TLSRPT = true
	case "off", "false", "0", "no":
	default:
		errs = append(errs, errors.New("ALIASZERO_TLSRPT must be on or off"))
	}
	c.TLSRPTContact = get("ALIASZERO_TLSRPT_CONTACT", "")
	if strings.ContainsAny(c.TLSRPTContact, "\r\n\"") {
		errs = append(errs, errors.New("ALIASZERO_TLSRPT_CONTACT must be one line with no quotes"))
	}
	switch c.Send {
	case "relay", "direct":
	case "auto":
		if c.SMTPHost == "" && c.DKIMKey == "" {
			errs = append(errs, errors.New("no way to send mail: set ALIASZERO_SMTP_HOST for an SMTP relay such as smtp.resend.com, or ALIASZERO_DKIM_KEY to deliver mail yourself (aliaszero dkim-key makes the key)"))
		}
	default:
		errs = append(errs, errors.New("ALIASZERO_SEND must be auto, relay or direct"))
	}
	if c.Send == "relay" && c.SMTPHost == "" {
		errs = append(errs, errors.New("ALIASZERO_SMTP_HOST must be set, for example smtp.resend.com, or set ALIASZERO_SEND=direct to deliver mail yourself"))
	}
	if c.SOCKS5 != "" && !c.CanDirect() {
		errs = append(errs, errors.New("ALIASZERO_SOCKS5 only applies to direct delivery, which needs ALIASZERO_DKIM_KEY"))
	}
	errs = append(errs, c.directSource(get)...)
	if c.CanRelay() {
		if p, err := strconv.Atoi(c.SMTPPort); err != nil || p <= 0 || p > 65535 {
			errs = append(errs, errors.New("ALIASZERO_SMTP_PORT must be a port number such as 587 or 465"))
		}
		switch pq := strings.ToLower(get("ALIASZERO_SMTP_PQ", "prefer")); pq {
		case "prefer", "require":
			c.SMTPRequirePQ = pq == "require"
		default:
			errs = append(errs, errors.New("ALIASZERO_SMTP_PQ must be prefer or require"))
		}
	}
	if c.Send == "direct" || c.CanDirect() {
		if c.DKIMKey == "" {
			errs = append(errs, errors.New("ALIASZERO_SEND=direct needs ALIASZERO_DKIM_KEY, a key file made with aliaszero dkim-key, since receiving servers drop unsigned mail"))
		}
		if !dkimSelector(c.DKIMSelector) {
			errs = append(errs, errors.New("ALIASZERO_DKIM_SELECTOR must be letters, digits and hyphens, such as aliaszero"))
		}
		if c.DirectTLS != "verify" && c.DirectTLS != "encrypt" {
			errs = append(errs, errors.New("ALIASZERO_DIRECT_TLS must be verify or encrypt"))
		}
	}
	if c.ReplyPrefix == "" || strings.ContainsAny(c.ReplyPrefix, "@ ") {
		errs = append(errs, errors.New("ALIASZERO_REPLY_PREFIX must be a local-part prefix such as reply+"))
	}
	for _, v := range strings.Split(get("ALIASZERO_ALIASES", ""), ";") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		a, err := mail.ParseAddress(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("ALIASZERO_ALIASES entry %q: %w", v, err))
			continue
		}
		if !c.OnOurDomain(a.Address) {
			errs = append(errs, fmt.Errorf("ALIASZERO_ALIASES entry %q is not on %s", a.Address, strings.Join(c.Domains(), " or ")))
		}
		if strings.HasPrefix(strings.ToLower(a.Address), c.ReplyPrefix) {
			errs = append(errs, fmt.Errorf("ALIASZERO_ALIASES entry %q starts with the reply prefix", a.Address))
		}
		c.Aliases = append(c.Aliases, a)
	}
	if len(c.Aliases) == 0 {
		errs = append(errs, errors.New(`ALIASZERO_ALIASES must list at least one address, for example "Support <support@example.com>"`))
	}
	for _, v := range strings.Split(get("ALIASZERO_OWNERS", ""), ",") {
		if v = strings.ToLower(strings.TrimSpace(v)); v == "" {
			continue
		}
		if _, err := mail.ParseAddress(v); err != nil {
			errs = append(errs, fmt.Errorf("ALIASZERO_OWNERS entry %q: %w", v, err))
			continue
		}
		if c.OnOurDomain(v) {
			errs = append(errs, fmt.Errorf("ALIASZERO_OWNERS entry %q is on the relay's own domain, which would loop", v))
		}
		c.Owners = append(c.Owners, v)
	}
	c.Inboxes, errs = loadInboxes(get("ALIASZERO_ALIAS_INBOXES", ""), c, errs)
	if len(c.Owners) == 0 && len(c.Inboxes) < len(c.Aliases) {
		errs = append(errs, errors.New("ALIASZERO_OWNERS must list the personal mailboxes allowed to reply"))
	}
	c.ForwardTo = strings.ToLower(get("ALIASZERO_FORWARD_TO", ""))
	if c.ForwardTo == "" && len(c.Owners) > 0 {
		c.ForwardTo = c.Owners[0]
	}
	if v := get("ALIASZERO_FORWARD_TO", ""); v != "" {
		a, err := mail.ParseAddress(v)
		switch {
		case err != nil || a.Name != "" || strings.ToLower(a.Address) != c.ForwardTo:
			errs = append(errs, fmt.Errorf("ALIASZERO_FORWARD_TO must be one plain address such as you@proton.me, got %q", v))
		case c.OnOurDomain(c.ForwardTo):
			errs = append(errs, fmt.Errorf("ALIASZERO_FORWARD_TO %q is on the relay's own domain, which would loop", v))
		}
	}
	c.DataKey = get("ALIASZERO_DATA_KEY", "")
	c.DataKeyFile = get("ALIASZERO_DATA_KEY_FILE", "")
	c.RecoveryPublicKey = get("ALIASZERO_RECOVERY_PUBLIC_KEY", "")
	c.BackupDir = get("ALIASZERO_BACKUP_DIR", filepath.Join(filepath.Dir(c.DBPath), "backups"))
	if d, err := time.ParseDuration(get("ALIASZERO_BACKUP_EVERY", "24h")); err != nil || d < 0 || (d > 0 && d < time.Minute) {
		errs = append(errs, errors.New("ALIASZERO_BACKUP_EVERY must be a duration such as 24h or 6h, at least 1m, or 0 to turn backups off"))
	} else {
		c.BackupEvery = d
	}
	queueDur := func(key, def string, least time.Duration) time.Duration {
		d, err := time.ParseDuration(get(key, def))
		if err != nil || d < least {
			errs = append(errs, fmt.Errorf("%s must be a duration such as %s, at least %s", key, def, least))
			return 0
		}
		return d
	}
	c.QueueFirstRetry = queueDur("ALIASZERO_QUEUE_FIRST_RETRY", "5m", time.Minute)
	c.QueueMaxRetryGap = queueDur("ALIASZERO_QUEUE_MAX_RETRY_GAP", "4h", 30*time.Minute)
	c.QueueGiveUp = queueDur("ALIASZERO_QUEUE_GIVE_UP", "96h", time.Hour)
	if c.QueueMaxRetryGap > 0 && c.QueueFirstRetry > c.QueueMaxRetryGap {
		errs = append(errs, errors.New("ALIASZERO_QUEUE_FIRST_RETRY can't be longer than ALIASZERO_QUEUE_MAX_RETRY_GAP"))
	}
	errs = append(errs, c.loadSafeCopy(get)...)
	if n, err := strconv.Atoi(get("ALIASZERO_BACKUP_KEEP", "7")); err != nil || n < 1 {
		errs = append(errs, errors.New("ALIASZERO_BACKUP_KEEP must be a whole number, at least 1"))
	} else {
		c.BackupKeep = n
	}
	for _, v := range strings.Split(get("ALIASZERO_OWNER_NAMES", ""), ",") {
		if v = strings.TrimSpace(v); v != "" {
			c.OwnerNames = append(c.OwnerNames, v)
		}
	}
	c.LeakPolicy = strings.ToLower(get("ALIASZERO_LEAK_POLICY", "rewrite"))
	switch c.LeakPolicy {
	case "rewrite", "block", "off":
	default:
		errs = append(errs, errors.New("ALIASZERO_LEAK_POLICY must be rewrite, block or off"))
	}
	if n, err := strconv.Atoi(get("ALIASZERO_RATE_PER_HOUR", "20")); err != nil || n < 0 {
		errs = append(errs, errors.New("ALIASZERO_RATE_PER_HOUR must be a whole number, 0 turns it off"))
	} else {
		c.RatePerHour = n
	}
	if n, err := strconv.Atoi(get("ALIASZERO_DOMAIN_RATE_PER_HOUR", "60")); err != nil || n < 0 {
		errs = append(errs, errors.New("ALIASZERO_DOMAIN_RATE_PER_HOUR must be a whole number, 0 turns it off"))
	} else {
		c.DomainRatePerHour = n
	}
	if n, err := strconv.Atoi(get("ALIASZERO_DMARC_FAIL_RATE_PER_HOUR", "5")); err != nil || n < 0 {
		errs = append(errs, errors.New("ALIASZERO_DMARC_FAIL_RATE_PER_HOUR must be a whole number, 0 turns it off"))
	} else {
		c.DMARCFailRatePerHour = n
	}
	if n, err := strconv.Atoi(get("ALIASZERO_DAILY_SEND_LIMIT", "90")); err != nil || n < 0 {
		errs = append(errs, errors.New("ALIASZERO_DAILY_SEND_LIMIT must be a whole number, 0 turns it off"))
	} else {
		c.DailySendLimit = n
	}
	switch v := strings.ToLower(get("ALIASZERO_SENDER_NOTICE", "on")); v {
	case "on", "true", "1", "yes":
		c.SenderNotice = true
	case "off", "false", "0", "no":
	default:
		errs = append(errs, errors.New("ALIASZERO_SENDER_NOTICE must be on or off"))
	}
	onOff := func(k, def string) bool {
		switch strings.ToLower(get(k, def)) {
		case "on", "true", "1", "yes":
			return true
		case "off", "false", "0", "no":
			return false
		}
		errs = append(errs, fmt.Errorf("%s must be on or off", k))
		return false
	}
	c.ReplyCc = onOff("ALIASZERO_REPLY_CC", "off")
	c.PGP = onOff("ALIASZERO_PGP", "off")
	c.PGPOwnerKey = get("ALIASZERO_PGP_OWNER_KEY", "")
	c.PGPWKD = onOff("ALIASZERO_PGP_WKD", "off")
	c.PGPRelayKey = onOff("ALIASZERO_PGP_RELAY_KEY", "off")
	c.PGPInboxKeys, errs = loadInboxKeys(get("ALIASZERO_PGP_INBOX_KEYS", ""), c, errs)
	if c.PGP && c.PGPOwnerKey == "" && len(c.PGPInboxKeys) == 0 && !c.PGPWKD && !c.PGPRelayKey {
		errs = append(errs, errors.New("ALIASZERO_PGP=on needs ALIASZERO_PGP_OWNER_KEY, ALIASZERO_PGP_INBOX_KEYS, ALIASZERO_PGP_WKD=on or ALIASZERO_PGP_RELAY_KEY=on"))
	}
	if rd, err := strconv.Atoi(get("ALIASZERO_PGP_ROTATE_DAYS", "10")); err != nil || rd < 2 || rd > 365 {
		errs = append(errs, errors.New("ALIASZERO_PGP_ROTATE_DAYS must be a whole number of days from 2 to 365"))
	} else {
		c.PGPRotate = time.Duration(rd) * 24 * time.Hour
	}
	c.PGPReplyFallback = strings.ToLower(get("ALIASZERO_PGP_REPLY_FALLBACK", "plain"))
	if c.PGPReplyFallback != "plain" && c.PGPReplyFallback != "refuse" {
		errs = append(errs, errors.New("ALIASZERO_PGP_REPLY_FALLBACK must be plain or refuse"))
	}
	lineDef, pipeDef, keyDef := "off", "off", ""
	if strings.TrimSpace(getenv("ALIASZERO_LINE")) == "" && strings.TrimSpace(getenv("ALIASZERO_PIPE")) == "" {
		if filepath.IsAbs(c.DBPath) {
			lineDef, pipeDef = "prefer", "on"
			keyDef = filepath.Join(filepath.Dir(c.DBPath), "line.key")
			c.LineAuto = true
		} else {
			c.LineAutoOff = "ALIASZERO_DB_PATH is not a full path, so there is no folder for the Line key"
		}
	}
	c.Line = strings.ToLower(get("ALIASZERO_LINE", lineDef))
	if c.Line != "off" && c.Line != "prefer" && c.Line != "require" {
		errs = append(errs, errors.New("ALIASZERO_LINE must be off, prefer or require"))
	}
	switch pq := strings.ToLower(get("ALIASZERO_LINE_PQ", "require")); pq {
	case "prefer", "require":
		c.LineRequirePQ = pq == "require"
	default:
		errs = append(errs, errors.New("ALIASZERO_LINE_PQ must be prefer or require"))
	}
	switch fb := strings.ToLower(get("ALIASZERO_LINE_FALLBACK", "protected")); fb {
	case "protected", "any":
		c.LineFallbackAny = fb == "any"
	default:
		errs = append(errs, errors.New("ALIASZERO_LINE_FALLBACK must be protected or any"))
	}
	c.LineListen = get("ALIASZERO_LINE_LISTEN", "")
	if c.LineListen != "" {
		if _, _, err := net.SplitHostPort(c.LineListen); err != nil {
			errs = append(errs, errors.New("ALIASZERO_LINE_LISTEN must be a UDP address such as :7443"))
		}
	}
	c.LineKey = get("ALIASZERO_LINE_KEY", keyDef)
	var err error
	if c.LinePeers, err = line.ParsePeers(get("ALIASZERO_LINE_PEERS", "")); err != nil {
		errs = append(errs, fmt.Errorf("ALIASZERO_LINE_PEERS: %w", err))
	}
	if c.LineClients, err = line.ParseClients(get("ALIASZERO_LINE_CLIENTS", "")); err != nil {
		errs = append(errs, fmt.Errorf("ALIASZERO_LINE_CLIENTS: %w", err))
	}
	for _, own := range append([]string{c.Domain}, c.MoreDomains...) {
		if _, self := c.LinePeers[strings.ToLower(own)]; self {
			errs = append(errs, fmt.Errorf("ALIASZERO_LINE_PEERS lists %s, a domain this relay serves, which would loop", own))
		}
	}
	lineUsed := c.Line != "off" || c.LineListen != ""
	if lineUsed && c.LineKey == "" {
		errs = append(errs, errors.New("ALIASZERO_LINE_KEY must be set when Line is on (aliaszero line keygen makes one)"))
	}
	if lineUsed && c.LineKey != "" && !filepath.IsAbs(c.LineKey) {
		errs = append(errs, errors.New("ALIASZERO_LINE_KEY must be a full path, for example /etc/aliaszero/line.key"))
	}
	switch v := strings.ToLower(get("ALIASZERO_PIPE", pipeDef)); v {
	case "off", "on":
		c.Pipe = v == "on"
	default:
		errs = append(errs, errors.New("ALIASZERO_PIPE must be off or on"))
	}
	c.PipeDir = get("ALIASZERO_PIPE_DIR", filepath.Join(filepath.Dir(c.DBPath), "pipe"))
	c.PipeResolver = get("ALIASZERO_PIPE_RESOLVER", "")
	errs = append(errs, checkResolver(get, "ALIASZERO_PIPE_RESOLVER", c.PipeResolver)...)
	if c.Pipe && !lineUsed && c.LineKey == "" {
		errs = append(errs, errors.New("ALIASZERO_PIPE=on needs ALIASZERO_LINE_KEY (aliaszero pipe setup makes one)"))
	}
	if c.Pipe && !lineUsed && c.LineKey != "" && !filepath.IsAbs(c.LineKey) {
		errs = append(errs, errors.New("ALIASZERO_LINE_KEY must be a full path, for example /etc/aliaszero/line.key"))
	}
	if c.Pipe && !filepath.IsAbs(c.PipeDir) {
		errs = append(errs, errors.New("ALIASZERO_PIPE_DIR must be a full path, for example /var/lib/aliaszero/pipe (set ALIASZERO_DB_PATH to a full path or set this)"))
	}
	// With the owner pipe on, peers are found from what they publish, so
	// Line needs none listed.
	if c.Line != "off" && len(c.LinePeers) == 0 && !c.Pipe {
		errs = append(errs, errors.New("ALIASZERO_LINE is on but ALIASZERO_LINE_PEERS lists no peers (or set ALIASZERO_PIPE=on)"))
	}
	if c.LineListen != "" && len(c.LinePeers) == 0 && len(c.LineClients) == 0 && !c.Pipe {
		errs = append(errs, errors.New("ALIASZERO_LINE_LISTEN is set but no peers or clients are allowed to connect (or set ALIASZERO_PIPE=on)"))
	}
	c.EncryptedReplies = strings.ToLower(get("ALIASZERO_ENCRYPTED_REPLIES", "refuse"))
	if c.EncryptedReplies != "refuse" && c.EncryptedReplies != "pass" {
		errs = append(errs, errors.New("ALIASZERO_ENCRYPTED_REPLIES must be refuse or pass"))
	}
	if c.PGPOwnerKey != "" && !filepath.IsAbs(c.PGPOwnerKey) {
		errs = append(errs, errors.New("ALIASZERO_PGP_OWNER_KEY must be a full path, for example /etc/aliaszero/owner.asc"))
	}
	switch v := get("ALIASZERO_REQUIRE_DKIM", "true"); v {
	case "true", "1", "yes":
		c.RequireDKIM = true
	case "false", "0", "no":
	default:
		errs = append(errs, errors.New("ALIASZERO_REQUIRE_DKIM must be true or false"))
	}
	switch v := get("ALIASZERO_ALLOW_UNSIGNED_TO", "0"); v {
	case "true", "1", "yes", "on":
		c.AllowUnsignedTo = true
	case "false", "0", "no", "off":
	default:
		errs = append(errs, errors.New("ALIASZERO_ALLOW_UNSIGNED_TO must be 1 or 0"))
	}
	switch v := get("ALIASZERO_ALLOW_OUTLOOK", "1"); v {
	case "true", "1", "yes", "on":
		c.AllowOutlook = true
	case "false", "0", "no", "off":
	default:
		errs = append(errs, errors.New("ALIASZERO_ALLOW_OUTLOOK must be 1 or 0"))
	}
	c.OutlookStart = strings.ToLower(get("ALIASZERO_OUTLOOK_START", "confirm"))
	if c.OutlookStart != "confirm" && c.OutlookStart != "refuse" {
		errs = append(errs, errors.New("ALIASZERO_OUTLOOK_START must be confirm or refuse"))
	}
	if n, err := strconv.Atoi(get("ALIASZERO_CONFIRM_DAILY_LIMIT", "20")); err != nil || n < 0 {
		errs = append(errs, errors.New("ALIASZERO_CONFIRM_DAILY_LIMIT must be a whole number, 0 turns it off"))
	} else {
		c.ConfirmDailyLimit = n
	}
	if v := get("ALIASZERO_SPAM_URL", ""); v != "" {
		u, err := spam.ParseURL(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("ALIASZERO_SPAM_URL: %w", err))
		}
		c.SpamURL = u
	}
	switch v := strings.ToLower(get("ALIASZERO_SPAM_SENDER_IP", "off")); v {
	case "on", "true", "1", "yes":
		c.SpamSenderIP = true
	case "off", "false", "0", "no":
	default:
		errs = append(errs, errors.New("ALIASZERO_SPAM_SENDER_IP must be on or off"))
	}
	switch v := strings.ToLower(get("ALIASZERO_SPAM_SPAMHAUS", "on")); v {
	case "on", "true", "1", "yes":
		c.SpamSpamhaus = true
	case "off", "false", "0", "no":
	default:
		errs = append(errs, errors.New("ALIASZERO_SPAM_SPAMHAUS must be on or off"))
	}
	c.SpamAction = strings.ToLower(get("ALIASZERO_SPAM_ACTION", "label"))
	if c.SpamAction != "label" && c.SpamAction != "reject" {
		errs = append(errs, errors.New("ALIASZERO_SPAM_ACTION must be label or reject"))
	}
	c.DMARCAction = strings.ToLower(get("ALIASZERO_DMARC_ACTION", "label"))
	if c.DMARCAction != "label" && c.DMARCAction != "hold" && c.DMARCAction != "reject" {
		errs = append(errs, errors.New("ALIASZERO_DMARC_ACTION must be label, hold or reject"))
	}
	c.Shield = strings.ToLower(get("ALIASZERO_SHIELD", "off"))
	if c.Shield != "off" && c.Shield != "watch" && c.Shield != "on" {
		errs = append(errs, errors.New("ALIASZERO_SHIELD must be off, watch or on"))
	}
	switch v := strings.ToLower(get("ALIASZERO_SHIELD_IMAGES", "block")); v {
	case "keep":
		c.ShieldKeepImages = true
	case "block":
	default:
		errs = append(errs, errors.New("ALIASZERO_SHIELD_IMAGES must be block or keep"))
	}
	if c.ScanRoomCmd = get("ALIASZERO_SCANROOM_CMD", ""); c.ScanRoomCmd != "" && !strings.HasPrefix(c.ScanRoomCmd, "/") {
		errs = append(errs, errors.New("ALIASZERO_SCANROOM_CMD must start with the full path of a program"))
	}
	if c.ScanRoomCmd != "" && c.Shield != "on" {
		errs = append(errs, errors.New("ALIASZERO_SCANROOM_CMD needs ALIASZERO_SHIELD=on"))
	}
	c.MetricsToken = get("ALIASZERO_METRICS_TOKEN", "")
	if c.MetricsToken != "" && (len(c.MetricsToken) < 32 || strings.ContainsAny(c.MetricsToken, " \t\r\n")) {
		errs = append(errs, errors.New("ALIASZERO_METRICS_TOKEN must be at least 32 characters with no spaces, for example from openssl rand -hex 32"))
	}
	errs = c.loadEvents(get, errs)
	c.TrustedProxies, errs = loadTrustedProxies(get("ALIASZERO_TRUSTED_PROXIES", ""), errs)
	days, err := strconv.Atoi(get("ALIASZERO_KEEP_DAYS", "180"))
	if err != nil || days < 1 {
		errs = append(errs, errors.New("ALIASZERO_KEEP_DAYS must be a whole number of days"))
	}
	c.Keep = time.Duration(days) * 24 * time.Hour
	return c, errors.Join(errs...)
}

// loadEvents reads the provider webhook settings. With none set the
// endpoint stays off. ALIASZERO_EVENTS_SECRET from earlier 2.0 builds is not
// one of them, so an old settings file never turns the endpoint on.
func (c *Config) loadEvents(get func(k, def string) string, errs []error) []error {
	c.EventsService = strings.ToLower(get("ALIASZERO_EVENTS_SERVICE", ""))
	c.EventsPassword = get("ALIASZERO_EVENTS_PASSWORD", "")
	c.EventsSigningKey = get("ALIASZERO_EVENTS_SIGNING_KEY", "")
	key := c.EventsSigningKey
	switch c.EventsService {
	case "":
		if c.EventsPassword != "" || key != "" {
			errs = append(errs, errors.New("ALIASZERO_EVENTS_PASSWORD and ALIASZERO_EVENTS_SIGNING_KEY do nothing without ALIASZERO_EVENTS_SERVICE: set the service too, or remove them"))
		}
		return errs
	case "resend", "postmark", "mailgun", "sendgrid":
	default:
		return append(errs, errors.New("ALIASZERO_EVENTS_SERVICE must be resend, postmark, mailgun or sendgrid, or empty to keep provider events off"))
	}
	if len(c.EventsPassword) < 32 || strings.ContainsAny(c.EventsPassword, " \t\r\n") {
		errs = append(errs, errors.New("ALIASZERO_EVENTS_PASSWORD must be at least 32 characters with no spaces when ALIASZERO_EVENTS_SERVICE is set, for example from openssl rand -hex 32"))
	}
	// The webhook package reads the keys, so a key accepted here is one
	// the server takes. The messages say where each key is found.
	switch c.EventsService {
	case "postmark":
		if key != "" {
			errs = append(errs, errors.New("ALIASZERO_EVENTS_SIGNING_KEY must be empty for postmark, which signs nothing: the password is its only check"))
		}
	case "resend":
		if _, err := webhook.ParseSecret(key); err != nil {
			errs = append(errs, errors.New("ALIASZERO_EVENTS_SIGNING_KEY must be the Resend webhook's signing secret, whsec_ followed by base64"))
		}
	case "mailgun":
		if _, err := webhook.ParseMailgunKey(key); err != nil {
			errs = append(errs, errors.New("ALIASZERO_EVENTS_SIGNING_KEY must be Mailgun's HTTP webhook signing key (not the API key), at least 16 characters with no spaces"))
		}
	case "sendgrid":
		if _, err := webhook.ParseSendGridKey(key); err != nil {
			errs = append(errs, errors.New("ALIASZERO_EVENTS_SIGNING_KEY must be the SendGrid Event Webhook verification key as the console shows it, a base64 ECDSA P-256 public key"))
		}
	}
	return errs
}

// loadTrustedProxies reads ALIASZERO_TRUSTED_PROXIES, addresses or ranges
// separated by commas, such as 127.0.0.1,::1. A range that holds every
// address is refused: every client could then name its own address.
func loadTrustedProxies(v string, errs []error) ([]netip.Prefix, []error) {
	var out []netip.Prefix
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, aerr := netip.ParseAddr(f)
			if aerr != nil {
				errs = append(errs, fmt.Errorf("ALIASZERO_TRUSTED_PROXIES entry %q is not an address or range such as 127.0.0.1 or 10.0.0.0/8", f))
				continue
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			errs = append(errs, fmt.Errorf("ALIASZERO_TRUSTED_PROXIES entry %q trusts every address, list only your proxies", f))
			continue
		}
		out = append(out, p.Masked())
	}
	return out, errs
}

// loadInboxKeys reads ALIASZERO_PGP_INBOX_KEYS, entries separated by ";",
// each a mailbox, "=", and the full path of its public key file:
// you@mail.example=/etc/aliaszero/you.asc. The mailbox must be one that gets
// forwards: the first mailbox of an ALIASZERO_ALIAS_INBOXES entry, or
// ALIASZERO_FORWARD_TO (whose key may also be set with
// ALIASZERO_PGP_OWNER_KEY, but not both).
func loadInboxKeys(v string, c Config, errs []error) (map[string]string, []error) {
	if strings.TrimSpace(v) == "" {
		return nil, errs
	}
	gets := map[string]bool{}
	if c.ForwardTo != "" {
		gets[c.ForwardTo] = true
	}
	for _, in := range c.Inboxes {
		gets[in.Owners[0]] = true
	}
	out := map[string]string{}
	for _, entry := range strings.Split(v, ";") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		left, right, ok := strings.Cut(entry, "=")
		box, path := strings.ToLower(strings.TrimSpace(left)), strings.TrimSpace(right)
		switch {
		case !ok || box == "" || path == "":
			errs = append(errs, fmt.Errorf("ALIASZERO_PGP_INBOX_KEYS entry %q must be a mailbox, =, and a key file, for example you@mail.example=/etc/aliaszero/you.asc", entry))
		case !filepath.IsAbs(path):
			errs = append(errs, fmt.Errorf("ALIASZERO_PGP_INBOX_KEYS entry for %s: %s must be a full path", box, path))
		case !gets[box]:
			errs = append(errs, fmt.Errorf("ALIASZERO_PGP_INBOX_KEYS entry for %s: no address forwards to that mailbox (use ALIASZERO_FORWARD_TO or the first mailbox of an ALIASZERO_ALIAS_INBOXES entry)", box))
		case out[box] != "":
			errs = append(errs, fmt.Errorf("ALIASZERO_PGP_INBOX_KEYS lists %s more than once", box))
		case box == c.ForwardTo && c.PGPOwnerKey != "":
			errs = append(errs, fmt.Errorf("ALIASZERO_PGP_INBOX_KEYS lists %s, whose key is already ALIASZERO_PGP_OWNER_KEY. Set it in one place", box))
		default:
			out[box] = path
		}
	}
	return out, errs
}

// loadInboxes reads ALIASZERO_ALIAS_INBOXES, a list of entries separated by
// ";". Each is a support address from ALIASZERO_ALIASES, "=", and one or more
// mailboxes separated by ",": founder@example.com=you@mail.example. The
// first mailbox gets that address's customer mail, and only the listed
// mailboxes may answer as it. A mailbox may belong to one group only: the
// mailboxes of ALIASZERO_OWNERS, or one list here (addresses with the same
// list share it), so it can never write as another group's address.
func loadInboxes(v string, c Config, errs []error) ([]Inbox, []error) {
	var out []Inbox
	known := map[string]bool{}
	for _, a := range c.Aliases {
		known[strings.ToLower(a.Address)] = true
	}
	listed := map[string]bool{}
	for _, entry := range strings.Split(v, ";") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		left, right, ok := strings.Cut(entry, "=")
		alias := strings.ToLower(strings.TrimSpace(left))
		if !ok || alias == "" || strings.TrimSpace(right) == "" {
			errs = append(errs, fmt.Errorf("ALIASZERO_ALIAS_INBOXES entry %q must be a support address, =, and a mailbox, for example founder@example.com=you@mail.example", entry))
			continue
		}
		if !known[alias] {
			errs = append(errs, fmt.Errorf("ALIASZERO_ALIAS_INBOXES entry %q names %s, which is not in ALIASZERO_ALIASES", entry, alias))
			continue
		}
		if listed[alias] {
			errs = append(errs, fmt.Errorf("ALIASZERO_ALIAS_INBOXES lists %s more than once", alias))
			continue
		}
		listed[alias] = true
		in := Inbox{Alias: alias}
		for _, o := range strings.Split(right, ",") {
			if o = strings.ToLower(strings.TrimSpace(o)); o == "" {
				continue
			}
			a, err := mail.ParseAddress(o)
			switch {
			case err != nil || a.Name != "" || strings.ToLower(a.Address) != o:
				errs = append(errs, fmt.Errorf("ALIASZERO_ALIAS_INBOXES entry for %s: %q must be one plain address such as you@mail.example", alias, o))
				continue
			case c.OnOurDomain(o):
				errs = append(errs, fmt.Errorf("ALIASZERO_ALIAS_INBOXES entry for %s: %q is on the relay's own domain, which would loop", alias, o))
				continue
			}
			if !contains(in.Owners, o) {
				in.Owners = append(in.Owners, o)
			}
		}
		if len(in.Owners) == 0 {
			errs = append(errs, fmt.Errorf("ALIASZERO_ALIAS_INBOXES entry for %s names no mailbox", alias))
			continue
		}
		out = append(out, in)
	}
	// Each mailbox answers for one group only.
	group := map[string]string{}
	for _, o := range c.Owners {
		group[o] = "ALIASZERO_OWNERS"
	}
	for _, in := range out {
		name := "the ALIASZERO_ALIAS_INBOXES list " + strings.Join(in.Owners, ",")
		for _, o := range in.Owners {
			if g, ok := group[o]; ok && g != name {
				errs = append(errs, fmt.Errorf("%s is in %s and in the ALIASZERO_ALIAS_INBOXES entry for %s (a mailbox can answer for one group of addresses only, so list it in one place)", o, g, in.Alias))
				continue
			}
			group[o] = name
		}
	}
	return out, errs
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Domains lists every domain the install serves, ALIASZERO_DOMAIN first.
func (c Config) Domains() []string {
	if c.Domain == "" {
		return c.MoreDomains
	}
	return append([]string{c.Domain}, c.MoreDomains...)
}

// OnOurDomain reports whether addr is on one of the install's domains.
func (c Config) OnOurDomain(addr string) bool {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return false
	}
	return contains(c.Domains(), strings.ToLower(addr[i+1:]))
}

// DomainName reports whether d looks like a domain name such as
// example.org, in lower case.
func DomainName(d string) bool { return domainName(d) }

// domainName reports whether d looks like a domain name: letters, digits,
// hyphens and dots, with at least one dot.
func domainName(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	for _, r := range d {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// dkimSelector reports whether s is one DNS label of letters, digits and
// hyphens.
func dkimSelector(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// SOCKS5Parts splits ALIASZERO_SOCKS5 into the proxy address and its login,
// which is empty when the proxy needs none.
func SOCKS5Parts(v string) (addr string, user *url.Userinfo, err error) {
	if !strings.Contains(v, "://") {
		v = "socks5://" + v
	}
	u, err := url.Parse(v)
	if err != nil {
		return "", nil, errors.New("must be host:port or socks5://user:password@host:port")
	}
	if u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return "", nil, errors.New("only socks5:// proxies are supported")
	}
	if host, port, err := net.SplitHostPort(u.Host); err != nil || host == "" || !validPort(port) {
		return "", nil, errors.New("must name a port, such as 127.0.0.1:1080")
	}
	return u.Host, u.User, nil
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

// CanRelay reports whether mail may go out through the SMTP relay: an SMTP
// host is set and ALIASZERO_SEND is not direct.
func (c Config) CanRelay() bool { return c.SMTPHost != "" && c.Send != "direct" }

// directSource reads ALIASZERO_DIRECT_IP_FAMILY and
// ALIASZERO_DIRECT_SOURCE_IP.
func (c *Config) directSource(get func(k, def string) string) (errs []error) {
	c.DirectIPFamily = strings.ToLower(get("ALIASZERO_DIRECT_IP_FAMILY", ""))
	switch c.DirectIPFamily {
	case "", "ipv4", "ipv6":
	default:
		errs = append(errs, errors.New("ALIASZERO_DIRECT_IP_FAMILY must be ipv4, ipv6 or empty for either"))
	}
	if v := get("ALIASZERO_DIRECT_SOURCE_IP", ""); v != "" {
		ip := net.ParseIP(v)
		switch {
		case ip == nil || ip.IsUnspecified() || ip.IsMulticast():
			errs = append(errs, fmt.Errorf("ALIASZERO_DIRECT_SOURCE_IP: %q is not a single unicast IP address", v))
		case ip.IsLoopback():
			errs = append(errs, fmt.Errorf("ALIASZERO_DIRECT_SOURCE_IP %s is a loopback address, which can't reach other mail servers", v))
		case c.DirectIPFamily == "ipv4" && ip.To4() == nil, c.DirectIPFamily == "ipv6" && ip.To4() != nil:
			errs = append(errs, fmt.Errorf("ALIASZERO_DIRECT_SOURCE_IP %s is not an %s address, as ALIASZERO_DIRECT_IP_FAMILY asks", v, c.DirectIPFamily))
		default:
			// Whether this machine has the address is checked by
			// CheckDirectSource, when serve starts.
			c.DirectSourceIP = ip.String()
		}
	}
	if c.DirectIPFamily == "" && c.DirectSourceIP == "" {
		return errs
	}
	if c.SOCKS5 != "" {
		errs = append(errs, errors.New("ALIASZERO_DIRECT_IP_FAMILY and ALIASZERO_DIRECT_SOURCE_IP don't apply with ALIASZERO_SOCKS5: the exit server picks the address mail leaves from"))
	} else if !c.CanDirect() {
		errs = append(errs, errors.New("ALIASZERO_DIRECT_IP_FAMILY and ALIASZERO_DIRECT_SOURCE_IP only apply to direct delivery, which needs ALIASZERO_DKIM_KEY"))
	}
	return errs
}

// CheckDirectSource checks that ALIASZERO_DIRECT_SOURCE_IP, when set, is
// an address of this machine. Only the process that sends mail binds it
// (bind(2) gives EADDRNOTAVAIL otherwise), so serve refuses to start when
// it fails, while admin commands, which may run on another machine, only
// warn. Load does not check it.
func (c Config) CheckDirectSource() error {
	if c.DirectSourceIP == "" {
		return nil
	}
	if err := isLocalAddr(net.ParseIP(c.DirectSourceIP)); err != nil {
		return fmt.Errorf("ALIASZERO_DIRECT_SOURCE_IP %s: %w", c.DirectSourceIP, err)
	}
	return nil
}

// interfaceAddrs lists the addresses of this machine's network
// interfaces. Tests replace it.
var interfaceAddrs = net.InterfaceAddrs

// isLocalAddr checks that ip is on one of this machine's interfaces, since
// a connection can only leave from such an address (bind(2) gives
// EADDRNOTAVAIL otherwise).
func isLocalAddr(ip net.IP) error {
	addrs, err := interfaceAddrs()
	if err != nil {
		return fmt.Errorf("could not list this machine's addresses to check it: %w", err)
	}
	for _, a := range addrs {
		var have net.IP
		switch a := a.(type) {
		case *net.IPNet:
			have = a.IP
		case *net.IPAddr:
			have = a.IP
		}
		if have.Equal(ip) {
			return nil
		}
	}
	return errors.New("is not an address of this machine")
}

// CanDirect reports whether AliasZero may deliver mail itself: a DKIM key is
// set and ALIASZERO_SEND is not relay.
func (c Config) CanDirect() bool { return c.DKIMKey != "" && c.Send != "relay" }

// checkResolver checks a DNSSEC resolver setting: host:port, or a comma
// list of up to dnslist.Max of them, asked in order when one is down. Their
// AD bit is trusted for DANE (TLSA and Line pins), and RFC 7672 section
// 2.1.1 and RFC 4035 section 4.9.3 trust the AD bit only from a resolver
// reached over a secure path, in practice one on this machine. Any other
// address needs NAME_REMOTE=on. Empty is fine.
func checkResolver(get func(string, string) string, name, v string) []error {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	list := dnslist.Split(v)
	if len(list) == 0 || len(list) > dnslist.Max {
		return []error{fmt.Errorf("%s must name one to %d resolvers, host:port separated by commas, such as 127.0.0.1:53,127.0.0.1:5353", name, dnslist.Max)}
	}
	seen := map[string]bool{}
	remote := false
	for _, r := range list {
		h, p, err := net.SplitHostPort(r)
		if err != nil || h == "" || p == "" {
			return []error{fmt.Errorf("%s must be host:port, such as 127.0.0.1:53, and %q is not", name, r)}
		}
		if seen[strings.ToLower(r)] {
			return []error{fmt.Errorf("%s names %s twice", name, r)}
		}
		seen[strings.ToLower(r)] = true
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			continue
		}
		remote = true
	}
	if !remote {
		return nil
	}
	switch strings.ToLower(get(name+"_REMOTE", "off")) {
	case "on", "true", "1", "yes":
		return nil
	case "off", "false", "0", "no":
		return []error{fmt.Errorf("%s must name resolvers on this machine, such as 127.0.0.1:53, since their DNSSEC answers travel unprotected; set %s_REMOTE=on only if the path to each is secured", name, name)}
	default:
		return []error{fmt.Errorf("%s_REMOTE must be on or off", name)}
	}
}

// loadSafeCopy reads the ALIASZERO_SAFE_* settings.
func (c *Config) loadSafeCopy(get func(string, string) string) []error {
	var errs []error
	c.SafeCopy = strings.ToLower(strings.TrimSpace(get("ALIASZERO_SAFE_COPY", "off")))
	switch c.SafeCopy {
	case "off", "dir", "post", "both":
	default:
		errs = append(errs, errors.New("ALIASZERO_SAFE_COPY must be off, dir, post or both"))
	}
	c.SafeDir = get("ALIASZERO_SAFE_DIR", filepath.Join(filepath.Dir(c.DBPath), "safe"))
	c.SafeURL = strings.TrimSpace(get("ALIASZERO_SAFE_URL", ""))
	c.SafeSecret = strings.TrimSpace(get("ALIASZERO_SAFE_SECRET", ""))
	switch v := strings.ToLower(get("ALIASZERO_SAFE_URL_PRIVATE", "off")); v {
	case "on", "true", "1", "yes":
		c.SafeURLPrivate = true
	case "off", "false", "0", "no":
	default:
		errs = append(errs, errors.New("ALIASZERO_SAFE_URL_PRIVATE must be on or off"))
	}
	if n, err := strconv.Atoi(get("ALIASZERO_SAFE_DAYS", "30")); err != nil || n < 1 || n > 365 {
		errs = append(errs, errors.New("ALIASZERO_SAFE_DAYS must be a whole number of days from 1 to 365"))
	} else {
		c.SafeDays = n
	}
	if n, err := strconv.Atoi(get("ALIASZERO_SAFE_MAX_MB", "1024")); err != nil || n < 16 {
		errs = append(errs, errors.New("ALIASZERO_SAFE_MAX_MB must be a whole number of megabytes, at least 16"))
	} else {
		c.SafeMaxMB = n
	}
	if c.SafeCopy == "off" {
		return errs
	}
	if c.RecoveryPublicKey == "" {
		errs = append(errs, errors.New("ALIASZERO_SAFE_COPY needs ALIASZERO_RECOVERY_PUBLIC_KEY: copies are sealed to your offline recovery key (see docs/RECOVERY.md)"))
	}
	if !filepath.IsAbs(c.SafeDir) {
		errs = append(errs, errors.New("ALIASZERO_SAFE_DIR must be a full path, for example /var/lib/aliaszero/safe (set ALIASZERO_DB_PATH to a full path or set this)"))
	}
	if c.SafeCopy == "post" || c.SafeCopy == "both" {
		u, err := url.Parse(c.SafeURL)
		switch {
		case c.SafeURL == "":
			errs = append(errs, fmt.Errorf("ALIASZERO_SAFE_COPY=%s needs ALIASZERO_SAFE_URL, your own https endpoint", c.SafeCopy))
		case err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "":
			errs = append(errs, errors.New("ALIASZERO_SAFE_URL must be an https:// URL without a user name, password or #fragment"))
		}
		if _, err := safecopy.ParseSecret(c.SafeSecret); err != nil {
			errs = append(errs, fmt.Errorf("ALIASZERO_SAFE_SECRET %v (aliaszero safe secret makes one)", err))
		}
	}
	return errs
}
