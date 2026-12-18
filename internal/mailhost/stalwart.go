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
	// sent perHour messages in the past hour. Each mailbox counts on its own.
	EnsureSendLimit(ctx context.Context, perHour int) error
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

// call sends one JMAP request with one method call and decodes the method's
// arguments into out.
func (s *Stalwart) call(ctx context.Context, method string, args any, out any) error {
	a, err := json.Marshal(args)
	if err != nil {
		return err
	}
	body := fmt.Sprintf(`{"using":%s,"methodCalls":[[%q,%s,"0"]]}`, stalwartUsing, method, a)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.URL, "/")+"/jmap/", strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.User != "" {
		req.SetBasicAuth(s.User, s.Secret)
	} else {
		req.Header.Set("Authorization", "Bearer "+s.Secret)
	}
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
	return s.create(ctx, "x:Account", obj)
}

// sendLimitName is the description of the Stalwart throttle that AliasZero
// owns. EnsureSendLimit finds it by this name and leaves every other
// throttle alone.
const sendLimitName = "AliasZero: messages each mailbox may send per hour"

// sendLimitMatch makes the throttle count signed-in sessions only. Without
// it the key would be the empty name for every server that delivers mail
// from outside, and all incoming mail would share one count.
const sendLimitMatch = "!is_empty(authenticated_as)"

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

// EnsureSendLimit implements Backend with Stalwart's own inbound throttle
// (the MtaInboundThrottle object), keyed on the signed-in account. Stalwart
// checks a throttle with that key once per message, at MAIL FROM
// (crates/common/src/config/smtp/queue.rs parse_inbound puts it in the
// sender list, crates/smtp/src/core/throttle.rs is_allowed checks it), and
// mail sent over JMAP goes through the same local SMTP session
// (crates/jmap/src/submission/set.rs). The throttle is written only when it
// is missing or different, and Stalwart is then told to reload its
// settings, because a changed throttle only takes effect on reload.
func (s *Stalwart) EnsureSendLimit(ctx context.Context, perHour int) error {
	if perHour < 1 {
		return errors.New("stalwart: the sending limit must be at least 1 a hour")
	}
	var r struct {
		List []throttle `json:"list"`
	}
	if err := s.call(ctx, "x:MtaInboundThrottle/get", map[string]any{"ids": nil}, &r); err != nil {
		return err
	}
	want := map[string]any{
		"enable":      true,
		"description": sendLimitName,
		"key":         map[string]bool{"authenticatedAs": true},
		"match":       map[string]any{"match": map[string]any{}, "else": sendLimitMatch},
		"rate":        map[string]any{"count": perHour, "period": time.Hour.Milliseconds()},
	}
	var found *throttle
	for i := range r.List {
		if r.List[i].Description == sendLimitName {
			found = &r.List[i]
			break
		}
	}
	if t := found; t != nil {
		if t.Enable && len(t.Key) == 1 && t.Key["authenticatedAs"] && len(t.Match.Match) == 0 &&
			t.Match.Else == sendLimitMatch && t.Rate.Count == perHour && t.Rate.Period == time.Hour.Milliseconds() {
			return nil
		}
		var u struct {
			Updated    map[string]any      `json:"updated"`
			NotUpdated map[string]setError `json:"notUpdated"`
		}
		if err := s.call(ctx, "x:MtaInboundThrottle/set", map[string]any{"update": map[string]any{t.ID: want}}, &u); err != nil {
			return err
		}
		if e, ok := u.NotUpdated[t.ID]; ok {
			return fmt.Errorf("stalwart: sending limit not updated: %w", e)
		}
		if _, ok := u.Updated[t.ID]; !ok {
			return errors.New("stalwart: sending limit update gave no answer")
		}
	} else if _, err := s.create(ctx, "x:MtaInboundThrottle", want); err != nil {
		return err
	}
	_, err := s.create(ctx, "x:Action", map[string]any{"@type": "ReloadSettings"})
	return err
}

// Ping checks that the server answers and the secret is accepted.
func (s *Stalwart) Ping(ctx context.Context) error {
	_, err := s.domains(ctx, []string{})
	return err
}
