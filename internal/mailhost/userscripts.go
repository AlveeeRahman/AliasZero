package mailhost

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// sieveUsing is the capability list for the JMAP Sieve calls (RFC 9661).
// The management key may read and change every account's scripts.
const sieveUsing = `["urn:ietf:params:jmap:core","urn:ietf:params:jmap:sieve"]`

// maxScriptRead caps how much of one script is read. Stalwart's own limit
// on a user script is far smaller (SieveUserInterpreter maxScriptSize).
const maxScriptRead = 1 << 20

type accountInfo struct {
	ID          string          `json:"id"`
	Type        string          `json:"@type"`
	DomainID    string          `json:"domainId"`
	Email       string          `json:"emailAddress"`
	Permissions json.RawMessage `json:"permissions"`
}

type permissionSet struct {
	Type     string          `json:"@type"`
	Enabled  map[string]bool `json:"enabledPermissions"`
	Disabled map[string]bool `json:"disabledPermissions"`
}

// withoutScriptRights returns the permissions an account should have so it
// can't save or turn on a filter script, and whether that differs from p.
// An account that takes its rights from its roles (Inherit) gets them
// merged with the four turned off, the way CreateMailbox makes new ones.
// An account with its own list (Merge or Replace) keeps every other right
// in it. ok is false for a kind of permissions AliasZero doesn't know.
func withoutScriptRights(raw json.RawMessage) (out map[string]any, changed, ok bool) {
	var p permissionSet
	if len(raw) > 0 && json.Unmarshal(raw, &p) != nil {
		return nil, false, false
	}
	switch p.Type {
	case "", "Inherit":
		p = permissionSet{Type: "Merge"}
		changed = true
	case "Merge", "Replace":
	default:
		return nil, false, false
	}
	enabled, disabled := map[string]bool{}, map[string]bool{}
	for k, v := range p.Enabled {
		if v {
			enabled[k] = true
		}
	}
	for k, v := range p.Disabled {
		if v {
			disabled[k] = true
		}
	}
	for _, r := range noUserScripts {
		if enabled[r] {
			delete(enabled, r)
			changed = true
		}
		if !disabled[r] {
			disabled[r] = true
			changed = true
		}
	}
	return map[string]any{"@type": p.Type, "enabledPermissions": enabled, "disabledPermissions": disabled}, changed, true
}

type sieveScript struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	BlobID   string `json:"blobId"`
	IsActive bool   `json:"isActive"`
}

// LockUserScripts brings mailboxes made before the panel turned off their
// script rights (CreateMailbox) in line with new ones. For every mailbox on
// the given mail server domains it turns off the rights to save and turn on
// filter scripts (noUserScripts), and makes harmless, without deleting,
// each script that could send mail looking as if another customer sent it
// (sieveRisk, stopRiskyScripts).
// The out-of-office reply that mail apps set is a script Stalwart writes
// with no :from, so it keeps working. It returns one line for each change,
// and writes nothing when everything is already in place.
func (s *Stalwart) LockUserScripts(ctx context.Context, domainIDs []string) ([]string, error) {
	want := map[string]bool{}
	for _, d := range domainIDs {
		want[d] = true
	}
	if len(want) == 0 {
		return nil, nil
	}
	var r struct {
		List []accountInfo `json:"list"`
	}
	if err := s.call(ctx, "x:Account/get", map[string]any{"ids": nil, "properties": []string{"id", "@type", "domainId", "emailAddress", "permissions"}}, &r); err != nil {
		return nil, err
	}
	var changes []string
	for _, a := range r.List {
		if a.Type != "User" || !want[a.DomainID] {
			continue
		}
		perm, changed, ok := withoutScriptRights(a.Permissions)
		switch {
		case !ok:
			changes = append(changes, fmt.Sprintf("%s: its permissions are of a kind AliasZero doesn't know, so they were left alone; turn off %s in Stalwart", a.Email, strings.Join(noUserScripts, ", ")))
		case changed:
			if err := s.update(ctx, "x:Account", a.ID, map[string]any{"permissions": perm}); err != nil {
				return changes, err
			}
			changes = append(changes, a.Email+": turned off the rights to save and turn on filter scripts")
		}
		c, err := s.stopRiskyScripts(ctx, a)
		if err != nil {
			return changes, err
		}
		changes = append(changes, c...)
	}
	return changes, nil
}

// stopRiskyScripts makes every script of the account that could send as
// another customer harmless: an active one is turned off, and each one's
// text is kept as comments, so the script does nothing if it is turned on
// again. Turning it off alone is not enough: Stalwart 1.4 lets a mailbox
// turn on one of its scripts over JMAP (SieveScript/set
// onSuccessActivateScript) even without jmapSieveScriptUpdate, so a
// mailbox could turn an old script back on. Nothing is deleted, and a
// script that includes one of these (RFC 6609) then includes only
// comments.
func (s *Stalwart) stopRiskyScripts(ctx context.Context, a accountInfo) ([]string, error) {
	var r struct {
		List []sieveScript `json:"list"`
	}
	if err := s.callUsing(ctx, sieveUsing, "SieveScript/get", map[string]any{"accountId": a.ID, "ids": nil}, &r); err != nil {
		return nil, err
	}
	var changes []string
	for _, sc := range r.List {
		body, tooLarge, err := s.download(ctx, a.ID, sc.BlobID)
		if err != nil {
			return changes, err
		}
		why := "it is larger than any script Stalwart runs"
		if !tooLarge {
			if why = sieveRisk(body); why == "" {
				continue
			}
		}
		if sc.IsActive {
			if err := s.deactivate(ctx, a, sc); err != nil {
				return changes, err
			}
		}
		if tooLarge {
			changes = append(changes, fmt.Sprintf("%s: turned off its filter script %q, because %s; delete it in Stalwart", a.Email, sc.Name, why))
			continue
		}
		if err := s.rewriteScript(ctx, a.ID, sc.ID, commentedOut(body)); err != nil {
			return changes, fmt.Errorf("stalwart: filter script of %s: %w", a.Email, err)
		}
		state := "kept"
		if sc.IsActive {
			state = "turned off and kept"
		}
		changes = append(changes, fmt.Sprintf("%s: filter script %q %s with its text as comments, so it does nothing, because %s", a.Email, sc.Name, state, why))
	}
	return changes, nil
}

func (s *Stalwart) deactivate(ctx context.Context, a accountInfo, sc sieveScript) error {
	var u struct {
		NotUpdated map[string]setError `json:"notUpdated"`
	}
	if err := s.callUsing(ctx, sieveUsing, "SieveScript/set", map[string]any{"accountId": a.ID, "onSuccessDeactivateScript": true}, &u); err != nil {
		return err
	}
	if e, ok := u.NotUpdated[sc.ID]; ok {
		return fmt.Errorf("stalwart: script of %s not turned off: %w", a.Email, e)
	}
	return nil
}

// commentedOut is a Sieve script whose every line is a comment (RFC 5228
// section 2.3), under a note saying why: the text stays readable and runs
// as nothing but the implicit keep. Characters a comment line can't hold
// (CR, NUL and other controls, invalid UTF-8) become "?".
func commentedOut(script string) string {
	var b strings.Builder
	b.WriteString("# Turned off by your mail provider: this script could send mail that\n")
	b.WriteString("# looks as if another address sent it. Its text is kept below.\n")
	for _, line := range strings.Split(strings.ToValidUTF8(script, "?"), "\n") {
		b.WriteString("# ")
		b.WriteString(strings.Map(func(r rune) rune {
			if r == '\t' || (r >= 0x20 && r != 0x7f) {
				return r
			}
			return '?'
		}, line))
		b.WriteString("\n")
	}
	return b.String()
}

// rewriteScript replaces a script's text, keeping its name and state.
func (s *Stalwart) rewriteScript(ctx context.Context, account, id, text string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.URL, "/")+"/jmap/upload/"+url.PathEscape(account)+"/", strings.NewReader(text))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/sieve")
	s.auth(req)
	resp, err := s.client().Do(req)
	if err != nil {
		return fmt.Errorf("stalwart: %w", err)
	}
	defer resp.Body.Close()
	var up struct {
		BlobID string `json:"blobId"`
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("stalwart: upload answered %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&up); err != nil || up.BlobID == "" {
		return fmt.Errorf("stalwart: upload gave no blob")
	}
	var u struct {
		Updated    map[string]any      `json:"updated"`
		NotUpdated map[string]setError `json:"notUpdated"`
	}
	if err := s.callUsing(ctx, sieveUsing, "SieveScript/set", map[string]any{"accountId": account, "update": map[string]any{id: map[string]any{"blobId": up.BlobID}}}, &u); err != nil {
		return err
	}
	if e, ok := u.NotUpdated[id]; ok {
		return e
	}
	if _, ok := u.Updated[id]; !ok {
		return fmt.Errorf("stalwart: script update gave no answer")
	}
	return nil
}

func (s *Stalwart) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// download fetches a blob of an account, such as a Sieve script. tooLarge
// is set, with no text, past maxScriptRead.
func (s *Stalwart) download(ctx context.Context, account, blob string) (text string, tooLarge bool, err error) {
	u := strings.TrimRight(s.URL, "/") + "/jmap/download/" + url.PathEscape(account) + "/" + url.PathEscape(blob) + "/script?accept=text/plain"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", false, err
	}
	s.auth(req)
	resp, err := s.client().Do(req)
	if err != nil {
		return "", false, fmt.Errorf("stalwart: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("stalwart: reading a script answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxScriptRead+1))
	if err != nil {
		return "", false, fmt.Errorf("stalwart: %w", err)
	}
	if len(b) > maxScriptRead {
		return "", true, nil
	}
	return string(b), false, nil
}
