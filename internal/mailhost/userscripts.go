package mailhost

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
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

// withoutHostedRights returns the permissions an account should have so it
// can't save or turn on a filter script or share a folder
// (hostedRightsOff), and whether that differs from p. An account that
// takes its rights from its roles (Inherit) gets them merged with those
// turned off, the way CreateMailbox makes new ones. An account with its own
// list (Merge or Replace) keeps every other right in it. ok is false for a
// kind of permissions AliasZero doesn't know.
func withoutHostedRights(raw json.RawMessage) (out map[string]any, changed, ok bool) {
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
	for _, r := range hostedRightsOff() {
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
// script and sharing rights (CreateMailbox) in line with new ones. For
// every mailbox on the given mail server domains it turns off the rights
// to save and turn on filter scripts (noUserScripts) and to share
// (noSharing), makes harmless, without deleting, each script that could
// send mail looking as if another customer sent it (sieveRisk,
// stopRiskyScripts), and takes back each share it made with an account on
// another domain (stopForeignShares).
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
	accounts := make(map[string]accountInfo, len(r.List))
	for _, a := range r.List {
		accounts[a.ID] = a
	}
	var changes []string
	for _, a := range r.List {
		if a.Type != "User" || !want[a.DomainID] {
			continue
		}
		perm, changed, ok := withoutHostedRights(a.Permissions)
		switch {
		case !ok:
			changes = append(changes, fmt.Sprintf("%s: its permissions are of a kind AliasZero doesn't know, so they were left alone; turn off %s in Stalwart", a.Email, strings.Join(hostedRightsOff(), ", ")))
		case changed:
			if err := s.update(ctx, "x:Account", a.ID, map[string]any{"permissions": perm}); err != nil {
				return changes, err
			}
			changes = append(changes, a.Email+": turned off the rights to save and turn on filter scripts and to share folders, calendars, address books and files")
		}
		c, err := s.stopRiskyScripts(ctx, a)
		if err != nil {
			return changes, err
		}
		changes = append(changes, c...)
		c, err = s.stopForeignShares(ctx, a, accounts)
		changes = append(changes, c...)
		if err != nil {
			return changes, err
		}
	}
	return changes, nil
}

// shareKinds are the JMAP objects Stalwart keeps shares on, with the word
// the operator's log uses for each. IMAP SETACL and WebDAV ACL change the
// same shares, so reading them over JMAP finds those too.
var shareKinds = []struct{ object, what string }{
	{"Mailbox", "folder"}, {"Calendar", "calendar"}, {"AddressBook", "address book"}, {"FileNode", "file"},
}

// shareUsing is the capability list for reading and changing shareWith on
// those objects (RFC 8621, RFC 9610, RFC 9670 and Stalwart's file nodes).
const shareUsing = `["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail","urn:ietf:params:jmap:calendars","urn:ietf:params:jmap:contacts","urn:ietf:params:jmap:filenode"]`

type sharedObject struct {
	ID        string                     `json:"id"`
	Name      string                     `json:"name"`
	ShareWith map[string]json.RawMessage `json:"shareWith"`
}

// stopForeignShares takes back every share of the account's folders,
// calendars, address books and files with an account on another domain,
// or with one the mail server no longer lists. Such a share could have put
// mail showing another customer's own domain in From into that customer's
// mail app. A share with an account on the same domain is the same
// customer's, so it stays. Only the shareWith entries are removed (a
// RFC 8620 section 5.3 patch); the object and its contents stay.
func (s *Stalwart) stopForeignShares(ctx context.Context, a accountInfo, accounts map[string]accountInfo) ([]string, error) {
	var changes []string
	for _, k := range shareKinds {
		var r struct {
			List []sharedObject `json:"list"`
		}
		if err := s.callUsing(ctx, shareUsing, k.object+"/get", map[string]any{"accountId": a.ID, "ids": nil, "properties": []string{"id", "name", "shareWith"}}, &r); err != nil {
			return changes, fmt.Errorf("stalwart: shares of %s: %w", a.Email, err)
		}
		for _, o := range r.List {
			patch := map[string]any{}
			var with []string
			for g := range o.ShareWith {
				ga, known := accounts[g]
				if known && ga.DomainID == a.DomainID {
					continue
				}
				patch["shareWith/"+pointerEscape(g)] = nil
				name := ga.Email
				if !known || name == "" {
					name = "an account the mail server no longer lists"
				}
				with = append(with, name)
			}
			if len(patch) == 0 {
				continue
			}
			var u struct {
				Updated    map[string]any      `json:"updated"`
				NotUpdated map[string]setError `json:"notUpdated"`
			}
			if err := s.callUsing(ctx, shareUsing, k.object+"/set", map[string]any{"accountId": a.ID, "update": map[string]any{o.ID: patch}}, &u); err != nil {
				return changes, err
			}
			if e, ok := u.NotUpdated[o.ID]; ok {
				return changes, fmt.Errorf("stalwart: share of %s's %s %q not taken back: %w", a.Email, k.what, o.Name, e)
			}
			if _, ok := u.Updated[o.ID]; !ok {
				return changes, fmt.Errorf("stalwart: %s/set gave no answer", k.object)
			}
			slices.Sort(with)
			changes = append(changes, fmt.Sprintf("%s: took back the share of its %s %q with %s, on another domain", a.Email, k.what, o.Name, strings.Join(with, ", ")))
		}
	}
	return changes, nil
}

// pointerEscape escapes a key for a JMAP patch path (RFC 6901 section 3,
// which RFC 8620 section 5.3 uses).
func pointerEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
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
