// Package mailhost is AliasZero's optional mail hosting mode: customers bring
// their own domain, prove they own it, publish the DNS records shown to them
// and make mailboxes on it. The mailboxes live on a Stalwart mail server that
// the operator runs. AliasZero talks to it only through Stalwart's JMAP
// management API, so Stalwart runs unmodified.
//
// The mode is off unless ALIASZERO_MAILHOST=stalwart is set.
package mailhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Backend is what the panel needs from the mail server. Stalwart implements
// it; tests use a fake.
type Backend interface {
	// EnsureDomain adds the domain if the server doesn't have it yet and
	// returns its id either way.
	EnsureDomain(ctx context.Context, name string) (string, error)
	// DomainZone returns the DNS records the server wants published for the
	// domain, in zone file form.
	DomainZone(ctx context.Context, id string) (string, error)
	// CreateMailbox makes a mailbox local@domain with a password and a
	// storage quota in bytes, and returns its id.
	CreateMailbox(ctx context.Context, local, domainID, password string, quotaBytes int64) (string, error)
	// EnsureSendLimit makes the server refuse a mailbox's mail once it has
	// sent to perHour recipients in the past hour, and hold back mail its
	// filter rules send past the same limit. Each mailbox counts on its own.
	EnsureSendLimit(ctx context.Context, perHour int) error
	// EnsureMailChecks turns on the server's checks against forged mail
	// and reports each one, with what to change where one was left alone.
	EnsureMailChecks(ctx context.Context) ([]Setting, error)
	// LockUserScripts takes the rights to save filter scripts and to
	// share folders from every mailbox on the given mail server domains,
	// turns off active scripts that could send as another customer, takes
	// back shares with accounts on other domains, and reports each change.
	LockUserScripts(ctx context.Context, domainIDs []string) ([]string, error)
}

// Stalwart is a client for Stalwart's JMAP management API (Stalwart 1.x).
// Management calls go to POST <URL>/jmap/ with the urn:stalwart:jmap
// capability.
type Stalwart struct {
	// URL is the server's base address, for example https://mail.example.com.
	URL string
	// User, when set, signs in with HTTP Basic as User and Secret. When it is
	// empty, Secret is sent as a Bearer token (a Stalwart API key).
	User   string
	Secret string
	HTTP   *http.Client
	// RelayLogin is the login the relay sends with when its SMTP settings
	// point at this server (ALIASZERO_SMTP_USERNAME). That mailbox's From
	// check skips the display name test, because the relay's forwards name
	// the customer there.
	RelayLogin string
}

// CheckURL refuses a Stalwart address that would send the admin secret in
// the clear: it must be https, or http only to a loopback address.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("must be an address such as https://mail.example.com")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return errors.New("must use https, http is only allowed to this machine (127.0.0.1)")
	}
	return errors.New("must start with https://")
}

const stalwartUsing = `["urn:ietf:params:jmap:core","urn:stalwart:jmap"]`

type jmapResponse struct {
	MethodResponses []json.RawMessage `json:"methodResponses"`
}

// call sends one JMAP request with one management method call and decodes
// the method's arguments into out.
func (s *Stalwart) call(ctx context.Context, method string, args any, out any) error {
	return s.callUsing(ctx, stalwartUsing, method, args, out)
}

// auth signs a request in with the operator's secret.
func (s *Stalwart) auth(req *http.Request) {
	if s.User != "" {
		req.SetBasicAuth(s.User, s.Secret)
	} else {
		req.Header.Set("Authorization", "Bearer "+s.Secret)
	}
}

// callUsing is call with the given JMAP capability list.
func (s *Stalwart) callUsing(ctx context.Context, using, method string, args any, out any) error {
	a, err := json.Marshal(args)
	if err != nil {
		return err
	}
	body := fmt.Sprintf(`{"using":%s,"methodCalls":[[%q,%s,"0"]]}`, using, method, a)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.URL, "/")+"/jmap/", strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	s.auth(req)
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("stalwart: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("stalwart: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("stalwart: %s answered %s", method, resp.Status)
	}
	var r jmapResponse
	if err := json.Unmarshal(raw, &r); err != nil || len(r.MethodResponses) != 1 {
		return fmt.Errorf("stalwart: %s: unexpected answer", method)
	}
	var triple []json.RawMessage
	if err := json.Unmarshal(r.MethodResponses[0], &triple); err != nil || len(triple) != 3 {
		return fmt.Errorf("stalwart: %s: unexpected answer", method)
	}
	var name string
	_ = json.Unmarshal(triple[0], &name)
	if name == "error" {
		var e struct {
			Type        string `json:"type"`
			Description string `json:"description"`
		}
		_ = json.Unmarshal(triple[1], &e)
		return fmt.Errorf("stalwart: %s: %s %s", method, e.Type, e.Description)
	}
	return json.Unmarshal(triple[1], out)
}

type setError struct {
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Properties  []string `json:"properties"`
}

func (e setError) Error() string {
	msg := e.Type
	if e.Description != "" {
		msg += ": " + e.Description
	}
	return msg
}

type setResult struct {
	Created map[string]struct {
		ID string `json:"id"`
	} `json:"created"`
	NotCreated map[string]setError `json:"notCreated"`
}

// create runs <object>/set with one object and returns the new id.
func (s *Stalwart) create(ctx context.Context, object string, obj map[string]any) (string, error) {
	var r setResult
	if err := s.call(ctx, object+"/set", map[string]any{"create": map[string]any{"n": obj}}, &r); err != nil {
		return "", err
	}
	if e, ok := r.NotCreated["n"]; ok {
		return "", fmt.Errorf("stalwart: %s not created: %w", object, e)
	}
	c, ok := r.Created["n"]
	if !ok || c.ID == "" {
		return "", fmt.Errorf("stalwart: %s/set gave no id", object)
	}
	return c.ID, nil
}

type domainInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	DNSZone string `json:"dnsZoneFile"`
}

func (s *Stalwart) domains(ctx context.Context, ids []string, props ...string) ([]domainInfo, error) {
	args := map[string]any{"ids": nil, "properties": append([]string{"id", "name"}, props...)}
	if ids != nil {
		args["ids"] = ids
	}
	var r struct {
		List []domainInfo `json:"list"`
	}
	if err := s.call(ctx, "x:Domain/get", args, &r); err != nil {
		return nil, err
	}
	return r.List, nil
}

// EnsureDomain implements Backend. The domain is looked up by name first,
// so running it twice never makes two domains.
func (s *Stalwart) EnsureDomain(ctx context.Context, name string) (string, error) {
	name = strings.ToLower(name)
	list, err := s.domains(ctx, nil)
	if err != nil {
		return "", err
	}
	for _, d := range list {
		if strings.EqualFold(d.Name, name) {
			return d.ID, nil
		}
	}
	// Stalwart makes the domain's DKIM keys itself (Ed25519 and RSA) and
	// lists their records in dnsZoneFile.
	return s.create(ctx, "x:Domain", map[string]any{"name": name})
}

// DomainZone implements Backend.
func (s *Stalwart) DomainZone(ctx context.Context, id string) (string, error) {
	list, err := s.domains(ctx, []string{id}, "dnsZoneFile")
	if err != nil {
		return "", err
	}
	if len(list) != 1 {
		return "", errors.New("stalwart: domain not found")
	}
	return list[0].DNSZone, nil
}

// CreateMailbox implements Backend. Stalwart names the account by its local
// part and domain id, and sets the address itself.
func (s *Stalwart) CreateMailbox(ctx context.Context, local, domainID, password string, quotaBytes int64) (string, error) {
	obj := map[string]any{
		"@type":       "User",
		"name":        local,
		"domainId":    domainID,
		"credentials": map[string]any{"0": map[string]any{"@type": "Password", "secret": password}},
	}
	if quotaBytes > 0 {
		obj["quotas"] = map[string]any{"maxDiskQuota": quotaBytes}
	}
	off := map[string]any{}
	for _, p := range hostedRightsOff() {
		off[p] = true
	}
	// Merge keeps every other right the mailbox gets from Stalwart's roles.
	obj["permissions"] = map[string]any{"@type": "Merge", "disabledPermissions": off}
	return s.create(ctx, "x:Account", obj)
}

// noUserScripts are the Stalwart rights that let a mailbox save and turn on
// a filter script of its own, over JMAP and ManageSieve. A user script can
// send mail as another customer (vacation :from, redirect after a header
// change) and Stalwart 1.4 has no setting that ties :from to the mailbox's
// own address, so hosted mailboxes don't get them. The out-of-office reply
// (JMAP VacationResponse) still works: Stalwart runs it without a user
// script.
var noUserScripts = []string{"jmapSieveScriptCreate", "jmapSieveScriptUpdate", "sievePutScript", "sieveSetActive"}

// noSharing are the Stalwart rights that let a mailbox share a folder,
// calendar, address book or file with another account. Stalwart lets any
// account share with any other on the server, whatever their domains, so a
// customer could put a folder of mail that shows another customer's own
// domain in From into that customer's mail app ("Shared Folders"), and
// that mail never passes the SMTP checks. The answer to IMAP SETACL also
// told whether an address exists. imapAclSet covers SETACL and DELETEACL
// (RFC 4314), the dav*Acl rights the WebDAV ACL method (RFC 3744).
// Stalwart 1.4 has no right for the JMAP shareWith property alone: it is
// accepted on every Mailbox, Calendar, AddressBook and FileNode create and
// update, so those JMAP rights are off too. Mail apps make and rename
// folders, calendars and address books over IMAP, CalDAV and CardDAV,
// which keep working, and reading the rights (GETACL, MYRIGHTS) stays.
var noSharing = []string{
	"imapAclSet", "davCalAcl", "davCardAcl", "davFileAcl",
	"jmapMailboxCreate", "jmapMailboxUpdate", "jmapCalendarCreate", "jmapCalendarUpdate",
	"jmapAddressBookCreate", "jmapAddressBookUpdate", "jmapFileNodeCreate", "jmapFileNodeUpdate",
}

// hostedRightsOff is every Stalwart right a hosted mailbox doesn't get.
func hostedRightsOff() []string {
	return append(append([]string{}, noUserScripts...), noSharing...)
}

// sendLimitName is the description of the Stalwart throttle that AliasZero
// owns. EnsureSendLimit finds it by this name (or sendLimitOldName, from
// before it counted recipients) and leaves every other throttle alone.
const (
	sendLimitName    = "AliasZero: recipients each mailbox may send to per hour"
	sendLimitOldName = "AliasZero: messages each mailbox may send per hour"
)

// sendLimitMatch makes the throttle count signed-in sessions only. Without
// it the key would be the empty name for every server that delivers mail
// from outside, and all incoming mail would share one count. Naming rcpt in
// it makes Stalwart check the throttle at each RCPT TO instead of once at
// MAIL FROM, so it counts recipients: one message to a hundred addresses
// uses a hundred.
const sendLimitMatch = "!is_empty(authenticated_as) && !is_empty(rcpt)"

type throttle struct {
	ID          string          `json:"id"`
	Enable      bool            `json:"enable"`
	Description string          `json:"description"`
	Key         map[string]bool `json:"key"`
	Match       struct {
		Match map[string]any `json:"match"`
		Else  string         `json:"else"`
	} `json:"match"`
	Rate struct {
		Count  int   `json:"count"`
		Period int64 `json:"period"`
	} `json:"rate"`
}

// EnsureSendLimit implements Backend with Stalwart's own throttles. The
// first (an MtaInboundThrottle) is keyed on the signed-in account, and its
// condition names rcpt, so Stalwart checks it at each RCPT TO and answers
// 452 past the limit (crates/common/src/config/smtp/queue.rs parse_inbound
// sorts throttles by the variables they use, crates/smtp/src/core/throttle.rs
// is_allowed checks them). Mail sent over JMAP goes through the same local
// SMTP session (crates/jmap/src/submission/set.rs). Mail a mailbox's Sieve script sends
// (redirect, notify, vacation) is queued by Stalwart with no signed-in
// session, so two MtaOutboundThrottles count it as it leaves the queue (see
// sendLimits); mail over such a limit waits in the queue for the next hour.
// Each throttle is written only when it is missing or different, and
// Stalwart is then told to reload its settings, because a changed throttle
// only takes effect on reload.
func (s *Stalwart) EnsureSendLimit(ctx context.Context, perHour int) error {
	if perHour < 1 {
		return errLimit
	}
	changed := false
	for _, w := range sendLimits(perHour) {
		c, err := s.ensureThrottle(ctx, w)
		if err != nil {
			return err
		}
		changed = changed || c
	}
	if !changed {
		return nil
	}
	return s.reload(ctx)
}

// Ping checks that the server answers and the secret is accepted.
func (s *Stalwart) Ping(ctx context.Context) error {
	_, err := s.domains(ctx, []string{})
	return err
}
