package webhook

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// testKey is a fresh random key for each test run, so no fixed key sits in
// the repo.
var testKey = func() Secret {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return Secret(b)
}()

func headers(id string, at time.Time, sigs string) http.Header {
	h := http.Header{}
	h.Set("svix-id", id)
	h.Set("svix-timestamp", strconv.FormatInt(at.Unix(), 10))
	h.Set("svix-signature", sigs)
	return h
}

func TestParseSecret(t *testing.T) {
	k, err := ParseSecret("whsec_" + base64.StdEncoding.EncodeToString(testKey))
	if err != nil || string(k) != string(testKey) {
		t.Fatalf("got %q %v", k, err)
	}
	for _, bad := range []string{"", "abc", "whsec_", "whsec_!!!", "whsec_" + base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := ParseSecret(bad); err == nil {
			t.Errorf("ParseSecret(%q) accepted", bad)
		}
	}
}

func TestVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"type":"email.bounced"}`)
	good := Sign(testKey, "msg_1", strconv.FormatInt(now.Unix(), 10), body)

	if id, err := Verify(testKey, headers("msg_1", now, "v1,"+good), body, now); err != nil || id != "msg_1" {
		t.Fatalf("good: %q %v", id, err)
	}
	// A rotated secret sends two signatures; one match is enough.
	if _, err := Verify(testKey, headers("msg_1", now, "v1,AAAA v1,"+good), body, now); err != nil {
		t.Fatalf("second of two: %v", err)
	}
	// The standard-webhooks header names work too.
	h := http.Header{}
	h.Set("webhook-id", "msg_1")
	h.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
	h.Set("webhook-signature", "v1,"+good)
	if _, err := Verify(testKey, h, body, now); err != nil {
		t.Fatalf("webhook- headers: %v", err)
	}

	bad := map[string]struct {
		h    http.Header
		body []byte
	}{
		"changed body":  {headers("msg_1", now, "v1,"+good), []byte(`{"type":"email.delivered"}`)},
		"other id":      {headers("msg_2", now, "v1,"+good), body},
		"old":           {headers("msg_1", now.Add(-10*time.Minute), "v1,"+Sign(testKey, "msg_1", strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10), body)), body},
		"future":        {headers("msg_1", now.Add(10*time.Minute), "v1,"+Sign(testKey, "msg_1", strconv.FormatInt(now.Add(10*time.Minute).Unix(), 10), body)), body},
		"wrong version": {headers("msg_1", now, "v2,"+good), body},
		"no signature":  {headers("msg_1", now, ""), body},
		"other key":     {headers("msg_1", now, "v1,"+Sign(Secret("another key, sixteen+"), "msg_1", strconv.FormatInt(now.Unix(), 10), body)), body},
	}
	for name, c := range bad {
		if _, err := Verify(testKey, c.h, c.body, now); err != ErrSignature {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestParse(t *testing.T) {
	cases := []struct {
		body string
		want relay.DeliveryEvent
	}{
		{`{"type":"email.bounced","created_at":"2026-12-13T00:00:00Z","data":{"email_id":"e1","from":"Support <support@example.com>","to":["jane@customer.example"],"message_id":"<m1@example.com>","bounce":{"message":"mailbox does not exist","subType":"Suppressed","type":"Permanent"}}}`,
			relay.DeliveryEvent{Kind: relay.EventBounced, Permanent: true, From: "Support <support@example.com>", To: []string{"jane@customer.example"}, MessageID: "<m1@example.com>", Detail: "Suppressed mailbox does not exist"}},
		{`{"type":"email.bounced","data":{"from":"support@example.com","to":["a@b.example"],"bounce":{"type":"Transient","subType":"General","message":"try later"}}}`,
			relay.DeliveryEvent{Kind: relay.EventBounced, From: "support@example.com", To: []string{"a@b.example"}, Detail: "General try later"}},
		{`{"type":"email.complained","data":{"from":"support@example.com","to":["a@b.example"]}}`,
			relay.DeliveryEvent{Kind: relay.EventComplained, Permanent: true, From: "support@example.com", To: []string{"a@b.example"}}},
		{`{"type":"email.suppressed","data":{"from":"support@example.com","to":["a@b.example"]}}`,
			relay.DeliveryEvent{Kind: relay.EventSuppressed, Permanent: true, From: "support@example.com", To: []string{"a@b.example"}}},
		{`{"type":"email.opened","data":{"from":"support@example.com","to":["a@b.example"]}}`,
			relay.DeliveryEvent{From: "support@example.com", To: []string{"a@b.example"}}},
	}
	for _, c := range cases {
		got, err := Parse([]byte(c.body))
		if err != nil {
			t.Fatal(err)
		}
		if got.Kind != c.want.Kind || got.Permanent != c.want.Permanent || got.From != c.want.From || got.MessageID != c.want.MessageID ||
			got.Detail != c.want.Detail || len(got.To) != len(c.want.To) || (len(got.To) > 0 && got.To[0] != c.want.To[0]) {
			t.Errorf("Parse(%s)\n got %+v\nwant %+v", c.body, got, c.want)
		}
	}
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatal("bad JSON accepted")
	}
}
