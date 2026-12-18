package mailhost

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// fakeJMAP answers the x:MtaInboundThrottle and x:Action calls the way
// Stalwart 1.3 does, and records every method called.
type fakeJMAP struct {
	mu        sync.Mutex
	throttles map[string]map[string]any
	calls     []string
	next      int
}

func (f *fakeJMAP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	var req struct {
		MethodCalls [][]json.RawMessage `json:"methodCalls"`
	}
	if err := json.Unmarshal(body, &req); err != nil || len(req.MethodCalls) != 1 {
		http.Error(w, "bad request", 400)
		return
	}
	var method string
	_ = json.Unmarshal(req.MethodCalls[0][0], &method)
	var args map[string]map[string]map[string]any
	_ = json.Unmarshal(req.MethodCalls[0][1], &args)
	f.calls = append(f.calls, method)
	var res any
	switch method {
	case "x:MtaInboundThrottle/get":
		list := []map[string]any{}
		for id, t := range f.throttles {
			c := map[string]any{"id": id}
			for k, v := range t {
				c[k] = v
			}
			list = append(list, c)
		}
		res = map[string]any{"list": list}
	case "x:MtaInboundThrottle/set":
		created, updated := map[string]any{}, map[string]any{}
		for k, obj := range args["create"] {
			f.next++
			id := "t" + string(rune('0'+f.next))
			f.throttles[id] = obj
			created[k] = map[string]any{"id": id}
		}
		for id, obj := range args["update"] {
			f.throttles[id] = obj
			updated[id] = nil
		}
		res = map[string]any{"created": created, "updated": updated}
	case "x:Action/set":
		res = map[string]any{"created": map[string]any{"n": map[string]any{"id": "a1"}}}
	default:
		http.Error(w, "unknown method", 400)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": []any{[]any{method, res, "0"}}})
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

// TestSendLimitUsesStalwartsOwnThrottle checks the throttle AliasZero asks
// Stalwart for: keyed on the signed-in account, so each mailbox has its own
// count (crates/smtp/src/core/throttle.rs, THROTTLE_AUTH_AS), counting
// signed-in sessions only, over one hour, and reloaded so it takes effect.
// Running it again changes nothing, and a new number updates the same one.
func TestSendLimitUsesStalwartsOwnThrottle(t *testing.T) {
	other := map[string]any{"enable": true, "description": "Sender IP throttle", "key": map[string]any{"remoteIp": true},
		"match": map[string]any{"match": map[string]any{}, "else": "true"}, "rate": map[string]any{"count": 5, "period": 1000}}
	f := &fakeJMAP{throttles: map[string]map[string]any{"ip": other}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &Stalwart{URL: srv.URL, User: "admin", Secret: "x"}
	ctx := context.Background()
	if err := s.EnsureSendLimit(ctx, 20); err != nil {
		t.Fatal(err)
	}
	var mine map[string]any
	for id, th := range f.throttles {
		if th["description"] == sendLimitName {
			mine = th
			if id == "ip" {
				t.Fatal("wrote over another throttle")
			}
		}
	}
	if mine == nil {
		t.Fatalf("no throttle made: %v", f.throttles)
	}
	b, _ := json.Marshal(mine)
	want := `{"description":"AliasZero: messages each mailbox may send per hour","enable":true,"key":{"authenticatedAs":true},"match":{"else":"!is_empty(authenticated_as)","match":{}},"rate":{"count":20,"period":3600000}}`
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
	if len(f.throttles) != 2 || f.count("x:Action/set") != 2 {
		t.Fatalf("a new limit made a second throttle or skipped the reload: %v %v", f.throttles, f.calls)
	}
	for _, th := range f.throttles {
		if th["description"] == sendLimitName && th["rate"].(map[string]any)["count"].(float64) != 30 {
			t.Fatalf("limit not updated: %v", th)
		}
	}
	if err := s.EnsureSendLimit(ctx, 0); err == nil {
		t.Fatal("a limit of 0 accepted")
	}
}
