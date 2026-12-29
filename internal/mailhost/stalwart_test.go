package mailhost

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeJMAP answers x:<Object>/get and /set calls the way Stalwart 1.4 does,
// for any object, keeps the objects in objs (object name, then id), and
// records every method called. One-of-a-kind settings have the id
// "singleton". x:Action/set is answered without keeping anything.
//
// Calls with an accountId (the JMAP Sieve calls) keep their objects under
// "<Object>@<accountId>". SieveScript/set with onSuccessDeactivateScript
// turns every script of the account off, GET /jmap/download/<account>/
// <blobId>/<name> answers with blobs[blobId], and POST /jmap/upload/... keeps
// the body as a new blob.
type fakeJMAP struct {
	mu    sync.Mutex
	objs  map[string]map[string]map[string]any
	blobs map[string]string
	calls []string
	next  int
}

func (f *fakeJMAP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodGet {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/jmap/download/"), "/")
		if b, ok := f.blobs[parts[min(1, len(parts)-1)]]; ok && strings.HasPrefix(r.URL.Path, "/jmap/download/") {
			f.calls = append(f.calls, "download")
			_, _ = io.WriteString(w, b)
			return
		}
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if strings.HasPrefix(r.URL.Path, "/jmap/upload/") {
		f.next++
		id := fmt.Sprintf("blob%d", f.next)
		if f.blobs == nil {
			f.blobs = map[string]string{}
		}
		f.blobs[id] = string(body)
		f.calls = append(f.calls, "upload")
		_ = json.NewEncoder(w).Encode(map[string]any{"blobId": id})
		return
	}
	var req struct {
		MethodCalls [][]json.RawMessage `json:"methodCalls"`
	}
	if err := json.Unmarshal(body, &req); err != nil || len(req.MethodCalls) != 1 {
		http.Error(w, "bad request", 400)
		return
	}
	var method string
	_ = json.Unmarshal(req.MethodCalls[0][0], &method)
	var args struct {
		AccountID  string                    `json:"accountId"`
		IDs        []string                  `json:"ids"`
		Create     map[string]map[string]any `json:"create"`
		Update     map[string]map[string]any `json:"update"`
		Destroy    []string                  `json:"destroy"`
		Deactivate bool                      `json:"onSuccessDeactivateScript"`
	}
	_ = json.Unmarshal(req.MethodCalls[0][1], &args)
	f.calls = append(f.calls, method)
	object, verb, _ := strings.Cut(method, "/")
	if args.AccountID != "" {
		object += "@" + args.AccountID
	}
	if f.objs == nil {
		f.objs = map[string]map[string]map[string]any{}
	}
	if f.objs[object] == nil {
		f.objs[object] = map[string]map[string]any{}
	}
	store := f.objs[object]
	var res any
	switch {
	case object == "x:Action" && verb == "set":
		res = map[string]any{"created": map[string]any{"n": map[string]any{"id": "a1"}}}
	case verb == "get":
		list := []map[string]any{}
		for id, o := range store {
			if args.IDs != nil && !slices.Contains(args.IDs, id) {
				continue
			}
			c := map[string]any{"id": id}
			for k, v := range o {
				c[k] = v
			}
			list = append(list, c)
		}
		res = map[string]any{"list": list}
	case verb == "set":
		created, updated := map[string]any{}, map[string]any{}
		for k, obj := range args.Create {
			f.next++
			id := fmt.Sprintf("o%d", f.next)
			store[id] = obj
			created[k] = map[string]any{"id": id}
		}
		notUpdated := map[string]any{}
		for id, patch := range args.Update {
			o, ok := store[id]
			if !ok {
				notUpdated[id] = map[string]any{"type": "notFound"}
				continue
			}
			for k, v := range patch {
				applyPatch(o, k, v)
			}
			updated[id] = nil
		}
		for _, id := range args.Destroy {
			delete(store, id)
		}
		if args.Deactivate {
			for id, o := range store {
				if o["isActive"] == true {
					o["isActive"] = false
					updated[id] = map[string]any{"isActive": false}
				}
			}
		}
		res = map[string]any{"created": created, "updated": updated, "notUpdated": notUpdated}
	default:
		http.Error(w, "unknown method", 400)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": []any{[]any{method, res, "0"}}})
}

// applyPatch sets one key of a JMAP /set update. A key with a slash is a
// path into the object (RFC 8620 section 5.3), and a null value there
// removes the last part.
func applyPatch(o map[string]any, key string, v any) {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
	}
	for _, p := range parts[:len(parts)-1] {
		next, ok := o[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			o[p] = next
		}
		o = next
	}
	last := parts[len(parts)-1]
	if v == nil && len(parts) > 1 {
		delete(o, last)
		return
	}
	o[last] = v
}

func (f *fakeJMAP) count(method string) int {
	n := 0
	for _, c := range f.calls {
		if c == method {
			n++
		}
	}
	return n
}

// writes counts the /set calls other than x:Action.
func (f *fakeJMAP) writes() int {
	n := 0
	for _, c := range f.calls {
		if strings.HasSuffix(c, "/set") && c != "x:Action/set" {
			n++
		}
	}
	return n
}

// named returns the object of the given type whose description is name.
func (f *fakeJMAP) named(object, name string) (string, map[string]any) {
	for id, o := range f.objs[object] {
		if o["description"] == name {
			return id, o
		}
	}
	return "", nil
}

// TestSendLimitUsesStalwartsOwnThrottle checks the throttle AliasZero asks
// Stalwart for: keyed on the signed-in account, so each mailbox has its own
// count (crates/smtp/src/core/throttle.rs, THROTTLE_AUTH_AS), counting
// recipients of signed-in sessions only, over one hour, and reloaded so it
// takes effect.
// Running it again changes nothing, and a new number updates the same one.
func TestSendLimitUsesStalwartsOwnThrottle(t *testing.T) {
	other := map[string]any{"enable": true, "description": "Sender IP throttle", "key": map[string]any{"remoteIp": true},
		"match": map[string]any{"match": map[string]any{}, "else": "true"}, "rate": map[string]any{"count": 5, "period": 1000}}
	f := &fakeJMAP{objs: map[string]map[string]map[string]any{"x:MtaInboundThrottle": {"ip": other}}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x"}
	ctx := context.Background()
	if err := s.EnsureSendLimit(ctx, 20); err != nil {
		t.Fatal(err)
	}
	id, mine := f.named("x:MtaInboundThrottle", sendLimitName)
	if mine == nil {
		t.Fatalf("no throttle made: %v", f.objs)
	}
	if id == "ip" {
		t.Fatal("wrote over another throttle")
	}
	b, _ := json.Marshal(mine)
	want := `{"description":"AliasZero: recipients each mailbox may send to per hour","enable":true,"key":{"authenticatedAs":true},"match":{"else":"!is_empty(authenticated_as) \u0026\u0026 !is_empty(rcpt)","match":{}},"rate":{"count":20,"period":3600000}}`
	if string(b) != want {
		t.Fatalf("throttle\n got %s\nwant %s", b, want)
	}
	if f.count("x:Action/set") != 1 {
		t.Fatalf("settings not reloaded once: %v", f.calls)
	}
	if err := s.EnsureSendLimit(ctx, 20); err != nil {
		t.Fatal(err)
	}
	if f.count("x:MtaInboundThrottle/set") != 1 || f.count("x:Action/set") != 1 {
		t.Fatalf("a second run with the same limit wrote again: %v", f.calls)
	}
	if err := s.EnsureSendLimit(ctx, 30); err != nil {
		t.Fatal(err)
	}
	if len(f.objs["x:MtaInboundThrottle"]) != 2 || f.count("x:Action/set") != 2 {
		t.Fatalf("a new limit made a second throttle or skipped the reload: %v %v", f.objs, f.calls)
	}
	if _, th := f.named("x:MtaInboundThrottle", sendLimitName); th["rate"].(map[string]any)["count"].(float64) != 30 {
		t.Fatalf("limit not updated: %v", th)
	}
	if err := s.EnsureSendLimit(ctx, 0); err == nil {
		t.Fatal("a limit of 0 accepted")
	}
}

// A hosted mailbox can't save filter scripts of its own. A script's vacation
// :from, editheader and redirect can send mail as another customer, and
// Stalwart 1.4 has no setting that ties :from to the mailbox's own address.
// The out-of-office reply (JMAP VacationResponse) keeps working, because
// Stalwart runs it without a user script.
func TestNewMailboxesCantSaveFilterScripts(t *testing.T) {
	f := &fakeJMAP{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, Secret: "k"}
	id, err := s.CreateMailbox(context.Background(), "support", "d1", "pw-pw-pw-pw-pw", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	acct := f.objs["x:Account"][id]
	perm, _ := acct["permissions"].(map[string]any)
	off, _ := perm["disabledPermissions"].(map[string]any)
	for _, p := range noUserScripts {
		if off[p] != true {
			t.Errorf("%s is not turned off: %v", p, acct["permissions"])
		}
	}
	if perm["@type"] != "Merge" {
		t.Errorf("the mailbox's other rights must stay as Stalwart gives them: %v", perm)
	}
}

// A hosted mailbox can't share a folder, calendar, address book or file
// with another account. Stalwart lets any account share with any other on
// the server (IMAP SETACL, RFC 4314; WebDAV ACL, RFC 3744; JMAP shareWith),
// so one customer could put a folder of mail showing another customer's
// own domain in From into that customer's mail app, past every SMTP check,
// and SETACL's answer told whether an address exists. Stalwart 1.4 has no
// right for JMAP shareWith alone, so JMAP can't make or change folders,
// calendars, address books or files on a hosted mailbox: mail apps do that
// over IMAP, CalDAV, CardDAV and WebDAV, which keep working. Reading the
// rights (GETACL, MYRIGHTS) and everything else stays as Stalwart gives it.
func TestNewMailboxesCantShareFolders(t *testing.T) {
	f := &fakeJMAP{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, Secret: "k"}
	id, err := s.CreateMailbox(context.Background(), "support", "d1", "pw-pw-pw-pw-pw", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	perm, _ := f.objs["x:Account"][id]["permissions"].(map[string]any)
	off, _ := perm["disabledPermissions"].(map[string]any)
	for _, p := range []string{"imapAclSet", "davCalAcl", "davCardAcl", "davFileAcl",
		"jmapMailboxCreate", "jmapMailboxUpdate", "jmapCalendarCreate", "jmapCalendarUpdate",
		"jmapAddressBookCreate", "jmapAddressBookUpdate", "jmapFileNodeCreate", "jmapFileNodeUpdate"} {
		if off[p] != true {
			t.Errorf("%s is not turned off: %v", p, perm)
		}
	}
	for _, p := range []string{"imapAclGet", "imapMyRights", "imapListRights", "imapCreate", "imapRename", "jmapMailboxGet", "jmapMailboxDestroy", "jmapEmailUpdate", "jmapVacationResponseUpdate", "davCalMkCol"} {
		if _, ok := off[p]; ok {
			t.Errorf("%s turned off, but it can't share anything", p)
		}
	}
}
