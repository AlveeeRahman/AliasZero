package webhook

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

var testNow = time.Unix(1_800_000_000, 0)

var testPassword = strings.Repeat("x", 40)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// testKey is a fresh random key for each test run, so no fixed key sits in
// the repo.
var testKey = Secret(randomBytes(32))

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func headers(id string, at time.Time, sigs string) http.Header {
	h := http.Header{}
	h.Set("svix-id", id)
	h.Set("svix-timestamp", strconv.FormatInt(at.Unix(), 10))
	h.Set("svix-signature", sigs)
	return h
}

func sameEvent(got, want relay.DeliveryEvent) bool {
	if got.Kind != want.Kind || got.Permanent != want.Permanent || got.From != want.From || got.MessageID != want.MessageID || len(got.To) != len(want.To) {
		return false
	}
	for i := range got.To {
		if got.To[i] != want.To[i] {
			return false
		}
	}
	return want.Detail == "" || strings.Contains(got.Detail, want.Detail)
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
	now := testNow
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
	old := now.Add(-10 * time.Minute)
	future := now.Add(10 * time.Minute)
	bad := map[string]struct {
		h    http.Header
		body []byte
		want error
	}{
		"changed body":  {headers("msg_1", now, "v1,"+good), []byte(`{"type":"email.delivered"}`), ErrSignature},
		"other id":      {headers("msg_2", now, "v1,"+good), body, ErrSignature},
		"old":           {headers("msg_1", old, "v1,"+Sign(testKey, "msg_1", strconv.FormatInt(old.Unix(), 10), body)), body, ErrStale},
		"future":        {headers("msg_1", future, "v1,"+Sign(testKey, "msg_1", strconv.FormatInt(future.Unix(), 10), body)), body, ErrStale},
		"wrong version": {headers("msg_1", now, "v2,"+good), body, ErrSignature},
		"no signature":  {headers("msg_1", now, ""), body, ErrSignature},
		"no headers":    {http.Header{}, body, ErrSignature},
		"other key":     {headers("msg_1", now, "v1,"+Sign(Secret("another key, sixteen+"), "msg_1", strconv.FormatInt(now.Unix(), 10), body)), body, ErrSignature},
	}
	for name, c := range bad {
		if _, err := Verify(testKey, c.h, c.body, now); err != c.want {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

func TestParseResendFixtures(t *testing.T) {
	from, to := "Example Support <support@example.com>", []string{"jane@customer.example"}
	cases := map[string]relay.DeliveryEvent{
		"bounced.json":           {Kind: relay.EventBounced, Permanent: true, From: from, To: to, MessageID: "<111-222-333@example.com>", Detail: "Permanent Suppressed"},
		"bounced-temporary.json": {Kind: relay.EventBounced, From: from, To: to, MessageID: "<111-222-334@example.com>", Detail: "Temporary"},
		"complained.json":        {Kind: relay.EventComplained, Permanent: true, From: from, To: to, MessageID: "<111-222-335@example.com>"},
		"suppressed.json":        {Kind: relay.EventSuppressed, Permanent: true, From: from, To: to, MessageID: "<111-222-336@example.com>", Detail: "OnAccountSuppressionList"},
		"delivery_delayed.json":  {Kind: relay.EventDelayed, From: from, To: to, MessageID: "<111-222-337@example.com>"},
		"failed.json":            {Kind: relay.EventFailed, From: from, To: to, MessageID: "<111-222-338@example.com>", Detail: "reached_daily_quota"},
		"delivered.json":         {Kind: relay.EventDelivered, From: from, To: to, MessageID: "<111-222-339@example.com>"},
		"opened.json":            {From: from, To: to, MessageID: "<111-222-340@example.com>"},
	}
	for name, want := range cases {
		got, err := Parse(fixture(t, "resend/"+name))
		if err != nil || !sameEvent(got, want) {
			t.Errorf("%s\n got %+v %v\nwant %+v", name, got, err, want)
		}
	}
	if _, err := Parse([]byte("not json")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad JSON: %v", err)
	}
}

func newReceiver(t *testing.T, service, key string) *Receiver {
	t.Helper()
	r, err := New(service, testPassword, key, newMemTokens())
	if err != nil {
		t.Fatal(err)
	}
	r.Now = func() time.Time { return testNow }
	return r
}

func TestNewChecksTheSettings(t *testing.T) {
	sg := sendgridPair(t)
	good := map[string]string{
		Resend:   "whsec_" + base64.StdEncoding.EncodeToString(testKey),
		Postmark: "",
		Mailgun:  hex.EncodeToString(randomBytes(16)),
		SendGrid: sg.b64,
	}
	for svc, key := range good {
		if _, err := New(svc, testPassword, key, newMemTokens()); err != nil {
			t.Errorf("%s: %v", svc, err)
		}
		if _, err := New(svc, "short", key, newMemTokens()); err == nil {
			t.Errorf("%s: short password accepted", svc)
		}
	}
	bad := map[string][2]string{
		"unknown":           {"ses", ""},
		"resend no key":     {Resend, ""},
		"postmark with key": {Postmark, "abc"},
		"mailgun no key":    {Mailgun, ""},
		"sendgrid no key":   {SendGrid, ""},
		"sendgrid garbage":  {SendGrid, "bm90IGEga2V5"},
	}
	for name, c := range bad {
		if _, err := New(c[0], testPassword, c[1], newMemTokens()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAuthorized(t *testing.T) {
	r := newReceiver(t, Postmark, "")
	req := func(set func(*http.Request)) *http.Request {
		q := httptest.NewRequest(http.MethodPost, "/events/postmark", nil)
		if set != nil {
			set(q)
		}
		return q
	}
	if !r.Authorized(req(func(q *http.Request) { q.SetBasicAuth(User, testPassword) })) {
		t.Fatal("good credentials refused")
	}
	for name, set := range map[string]func(*http.Request){
		"none":           nil,
		"other user":     func(q *http.Request) { q.SetBasicAuth("admin", testPassword) },
		"wrong password": func(q *http.Request) { q.SetBasicAuth(User, testPassword+"x") },
		"empty password": func(q *http.Request) { q.SetBasicAuth(User, "") },
		"bearer":         func(q *http.Request) { q.Header.Set("Authorization", "Bearer "+testPassword) },
	} {
		if r.Authorized(req(set)) {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestResendReceive(t *testing.T) {
	r := newReceiver(t, Resend, "whsec_"+base64.StdEncoding.EncodeToString(testKey))
	body := fixture(t, "resend/bounced.json")
	ts := strconv.FormatInt(testNow.Unix(), 10)
	b, err := r.Receive(context.Background(), headers("msg_7", testNow, "v1,"+Sign(testKey, "msg_7", ts, body)), body)
	if err != nil || len(b.Events) != 1 || b.Events[0].ID != "resend:msg_7" || !b.Events[0].Event.Permanent {
		t.Fatalf("%+v %v", b, err)
	}
	b.Done(true)
	other := Secret(randomBytes(32))
	if _, err := r.Receive(context.Background(), headers("msg_7", testNow, "v1,"+Sign(other, "msg_7", ts, body)), body); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	// A good signature over a body that is not JSON is malformed.
	junk := []byte("{not json")
	if _, err := r.Receive(context.Background(), headers("msg_8", testNow, "v1,"+Sign(testKey, "msg_8", ts, junk)), junk); !errors.Is(err, ErrMalformed) {
		t.Fatalf("junk: %v", err)
	}
}

func TestPostmarkFixtures(t *testing.T) {
	r := newReceiver(t, Postmark, "")
	to := []string{"jane@customer.example"}
	cases := []struct {
		file, trace, id string
		want            relay.DeliveryEvent
	}{
		{"bounce-hard.json", "", "postmark:Bounce:692560173", relay.DeliveryEvent{Kind: relay.EventBounced, Permanent: true, From: "support@example.com", To: to, MessageID: "<az.4f2c9a@example.com>", Detail: "HardBounce"}},
		{"bounce-soft.json", "", "postmark:Bounce:692560175", relay.DeliveryEvent{Kind: relay.EventBounced, From: "support@example.com", To: to, MessageID: "<az.4f2c9b@example.com>", Detail: "SoftBounce"}},
		{"spam-complaint.json", "trace-1", "postmark:trace:trace-1", relay.DeliveryEvent{Kind: relay.EventComplained, Permanent: true, From: "support@example.com", To: to, MessageID: "<az.4f2c9a@example.com>"}},
		{"subscription-change.json", "", "", relay.DeliveryEvent{Kind: relay.EventSuppressed, Permanent: true, To: to, MessageID: "<az.4f2c9a@example.com>", Detail: "ManualSuppression"}},
		{"delivery.json", "", "", relay.DeliveryEvent{Kind: relay.EventDelivered, To: to, MessageID: "<az.4f2c9a@example.com>"}},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.trace != "" {
			h.Set("X-PM-Webhook-Trace-Id", c.trace)
		}
		b, err := r.Receive(context.Background(), h, fixture(t, "postmark/"+c.file))
		if err != nil || len(b.Events) != 1 {
			t.Fatalf("%s: %+v %v", c.file, b, err)
		}
		e := b.Events[0]
		if !sameEvent(e.Event, c.want) {
			t.Errorf("%s\n got %+v\nwant %+v", c.file, e.Event, c.want)
		}
		if c.id != "" && e.ID != c.id || !strings.HasPrefix(e.ID, "postmark:") {
			t.Errorf("%s: id %q, want %q", c.file, e.ID, c.id)
		}
	}
	// A record with no ID gets the same id when it is sent again.
	a, _ := r.Receive(context.Background(), http.Header{}, fixture(t, "postmark/delivery.json"))
	b, _ := r.Receive(context.Background(), http.Header{}, fixture(t, "postmark/delivery.json"))
	if a.Events[0].ID != b.Events[0].ID {
		t.Fatal("retry of a record with no ID got a new id")
	}
	if _, err := r.Receive(context.Background(), http.Header{}, []byte("[1,2")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("junk: %v", err)
	}
}

func TestPostmarkBounceTypes(t *testing.T) {
	cases := []struct {
		typ       string
		inactive  bool
		kind      string
		permanent bool
	}{
		{"HardBounce", true, relay.EventBounced, true},
		{"BadEmailAddress", false, relay.EventBounced, true},
		{"ManuallyDeactivated", true, relay.EventSuppressed, true},
		{"Transient", false, relay.EventBounced, false},
		{"SoftBounce", false, relay.EventBounced, false},
		{"DnsError", false, relay.EventBounced, false},
		{"Blocked", false, relay.EventBounced, false},
		{"SpamNotification", false, relay.EventBounced, false},
		{"DMARCPolicy", false, relay.EventBounced, false},
		{"AutoResponder", false, "", false},
		{"Unsubscribe", false, "", false},
		// Postmark deactivated the address after repeated soft bounces.
		{"SoftBounce", true, relay.EventSuppressed, true},
		{"InboundError", true, "", false},
	}
	for _, c := range cases {
		body, _ := json.Marshal(map[string]any{"RecordType": "Bounce", "ID": 1, "Type": c.typ, "Email": "jane@customer.example", "From": "support@example.com", "Inactive": c.inactive})
		ev, _, err := parsePostmark(body)
		if err != nil || ev.Kind != c.kind || ev.Permanent != c.permanent {
			t.Errorf("%s inactive=%v: got %q %v %v", c.typ, c.inactive, ev.Kind, ev.Permanent, err)
		}
	}
	// Postmark's own MessageID is not a Message-ID, so without the
	// metadata the event has none.
	ev, _, _ := parsePostmark([]byte(`{"RecordType":"Bounce","ID":2,"Type":"HardBounce","MessageID":"883953f4-6105-42a2-a16a-77a8eac79483","Email":"jane@customer.example","From":"support@example.com"}`))
	if ev.MessageID != "" {
		t.Fatalf("Postmark's id taken as a Message-ID: %q", ev.MessageID)
	}
	// A reactivation never turns an address back on.
	ev, _, _ = parsePostmark([]byte(`{"RecordType":"SubscriptionChange","Recipient":"jane@customer.example","SuppressSending":false}`))
	if ev.Kind != "" {
		t.Fatalf("reactivation: %+v", ev)
	}
}

// mailgunBodyFor wraps event data as Mailgun posts it, signed with key.
func mailgunBodyFor(t *testing.T, key []byte, eventData []byte, token string, at time.Time) []byte {
	t.Helper()
	ts := strconv.FormatInt(at.Unix(), 10)
	b, err := json.Marshal(map[string]any{
		"signature":  map[string]string{"timestamp": ts, "token": token, "signature": MailgunSign(key, ts, token)},
		"event-data": json.RawMessage(eventData),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMailgunFixtures(t *testing.T) {
	key := hex.EncodeToString(randomBytes(16))
	r := newReceiver(t, Mailgun, key)
	from, to := "Example Support <support@example.com>", []string{"jane@customer.example"}
	cases := map[string]relay.DeliveryEvent{
		"failed-permanent.json":  {Kind: relay.EventBounced, Permanent: true, From: from, To: to, MessageID: "<20260212174255.58bbb7ce85a423e5@example.com>", Detail: "550"},
		"failed-temporary.json":  {Kind: relay.EventDelayed, From: from, To: to, MessageID: "<20260212174255.58bbb7ce85a423e6@example.com>", Detail: "421"},
		"failed-suppressed.json": {Kind: relay.EventSuppressed, Permanent: true, From: from, To: to, MessageID: "<20260212174255.58bbb7ce85a423e7@example.com>", Detail: "suppress-bounce"},
		"complained.json":        {Kind: relay.EventComplained, Permanent: true, From: from, To: to, MessageID: "<20260212174255.58bbb7ce85a423e8@example.com>"},
		"delivered.json":         {Kind: relay.EventDelivered, From: from, To: to, MessageID: "<20260212174255.58bbb7ce85a423e9@example.com>"},
		"opened.json":            {To: to, MessageID: "<20260212174255.58bbb7ce85a423ea@example.com>"},
	}
	i := 0
	for name, want := range cases {
		i++
		data := fixture(t, "mailgun/"+name)
		var id struct{ ID string }
		_ = json.Unmarshal(data, &id)
		b, err := r.Receive(context.Background(), nil, mailgunBodyFor(t, []byte(key), data, "token"+strconv.Itoa(i)+strings.Repeat("t", 40), testNow))
		if err != nil || len(b.Events) != 1 {
			t.Fatalf("%s: %+v %v", name, b, err)
		}
		b.Done(true)
		if got := b.Events[0]; got.ID != "mailgun:"+id.ID || !sameEvent(got.Event, want) {
			t.Errorf("%s\n got %+v\nwant %+v", name, got, want)
		}
	}
}

func TestMailgunPermanentFailuresThatDoNotStopTheAddress(t *testing.T) {
	for _, d := range []string{
		`{"event":"failed","id":"a","severity":"permanent","reason":"old","recipient":"jane@customer.example"}`,
		`{"event":"failed","id":"b","severity":"permanent","reason":"generic","recipient":"jane@customer.example","delivery-status":{"code":554,"message":"spam content"}}`,
		`{"event":"rejected","id":"c","recipient":"jane@customer.example","reject":{"reason":"Sandbox subdomains are for test purposes only"}}`,
	} {
		var data mailgunEventData
		if err := json.Unmarshal([]byte(d), &data); err != nil {
			t.Fatal(err)
		}
		if ev := parseMailgun(data); ev.Kind != relay.EventFailed || ev.Permanent {
			t.Errorf("%s: %+v", d, ev)
		}
	}
}

func TestMailgunSignatureAndReplay(t *testing.T) {
	key := []byte(hex.EncodeToString(randomBytes(16)))
	r := newReceiver(t, Mailgun, string(key))
	data := fixture(t, "mailgun/failed-permanent.json")
	token := strings.Repeat("a", 50)
	body := mailgunBodyFor(t, key, data, token, testNow)

	b, err := r.Receive(context.Background(), nil, body)
	if err != nil {
		t.Fatal(err)
	}
	// While the first request has no answer, the same token is busy.
	if _, err := r.Receive(context.Background(), nil, body); !errors.Is(err, ErrBusy) {
		t.Fatalf("token in use: %v", err)
	}
	// The relay failed, so Mailgun's retry with the same token is taken.
	b.Done(false)
	b, err = r.Receive(context.Background(), nil, body)
	if err != nil {
		t.Fatalf("retry after a failure: %v", err)
	}
	b.Done(true)
	// Once settled, the token is never honoured again, even with other
	// event data under it.
	if _, err := r.Receive(context.Background(), nil, body); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed token: %v", err)
	}
	if _, err := r.Receive(context.Background(), nil, mailgunBodyFor(t, key, fixture(t, "mailgun/delivered.json"), token, testNow)); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed token, other data: %v", err)
	}

	bad := map[string]struct {
		body []byte
		want error
	}{
		"wrong key": {mailgunBodyFor(t, randomBytes(16), data, strings.Repeat("b", 50), testNow), ErrSignature},
		"stale":     {mailgunBodyFor(t, key, data, strings.Repeat("c", 50), testNow.Add(-MailgunWindow-time.Minute)), ErrStale},
		"future":    {mailgunBodyFor(t, key, data, strings.Repeat("d", 50), testNow.Add(MailgunWindow+time.Minute)), ErrStale},
		"no sig":    {[]byte(`{"event-data":` + string(data) + `}`), ErrSignature},
		"forged": {[]byte(`{"signature":{"timestamp":"` + strconv.FormatInt(testNow.Unix(), 10) + `","token":"` + strings.Repeat("e", 50) +
			`","signature":"` + strings.Repeat("0", 64) + `"},"event-data":` + string(data) + `}`), ErrSignature},
		"not hex": {[]byte(`{"signature":{"timestamp":"1","token":"x","signature":"zz"}}`), ErrSignature},
		"junk":    {[]byte(`{"signature":`), ErrMalformed},
	}
	for name, c := range bad {
		if _, err := r.Receive(context.Background(), nil, c.body); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	// Within the window, as late as a Mailgun retry, is fine, and a number
	// timestamp works too.
	ts := testNow.Add(-8 * time.Hour).Unix()
	tok := strings.Repeat("f", 50)
	flat := map[string]any{}
	_ = json.Unmarshal(data, &flat)
	flat["id"] = "flat-1"
	flat["signature"] = map[string]any{"timestamp": ts, "token": tok, "signature": MailgunSign(key, strconv.FormatInt(ts, 10), tok)}
	flatBody, _ := json.Marshal(flat)
	b, err = r.Receive(context.Background(), nil, flatBody)
	if err != nil || len(b.Events) != 1 || b.Events[0].ID != "mailgun:flat-1" || !b.Events[0].Event.Permanent {
		t.Fatalf("flat shape: %+v %v", b, err)
	}
	b.Done(true)
}

type sendgridKeyPair struct {
	priv *ecdsa.PrivateKey
	b64  string
}

func sendgridPair(t *testing.T) sendgridKeyPair {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return sendgridKeyPair{k, base64.StdEncoding.EncodeToString(der)}
}

func (p sendgridKeyPair) headers(t *testing.T, body []byte, at time.Time) http.Header {
	t.Helper()
	ts := strconv.FormatInt(at.Unix(), 10)
	sig, err := ecdsa.SignASN1(rand.Reader, p.priv, SendGridDigest(ts, body))
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("X-Twilio-Email-Event-Webhook-Signature", base64.StdEncoding.EncodeToString(sig))
	h.Set("X-Twilio-Email-Event-Webhook-Timestamp", ts)
	return h
}

func TestSendGridBatch(t *testing.T) {
	p := sendgridPair(t)
	r := newReceiver(t, SendGrid, p.b64)
	body := fixture(t, "sendgrid/batch.json")
	b, err := r.Receive(context.Background(), p.headers(t, body, testNow), body)
	if err != nil {
		t.Fatal(err)
	}
	b.Done(true)
	if b.Skipped != 2 {
		t.Errorf("skipped %d, want 2", b.Skipped)
	}
	want := []Event{
		{"sendgrid:6g4ZI7SA-xmRDv57GoPIPw==", relay.DeliveryEvent{Kind: relay.EventBounced, Permanent: true, To: []string{"jane@customer.example"}, MessageID: "<az.5a1@example.com>", Detail: "unknown recipient"}},
		{"sendgrid:7g4ZI7SA-xmRDv57GoPIPw==", relay.DeliveryEvent{Kind: relay.EventBounced, To: []string{"sam@other.example"}, MessageID: "<14c5d75ce94.dfd.64b469@ismtpd-555>", Detail: "blocked"}},
		{"sendgrid:zmzJhfJgAfUSOW80yEbPyw==", relay.DeliveryEvent{Kind: relay.EventSuppressed, Permanent: true, To: []string{"lee@third.example"}, MessageID: "<az.5a3@example.com>", Detail: "Bounced Address"}},
		{"sendgrid:amzJhfJgAfUSOW80yEbPyw==", relay.DeliveryEvent{Kind: relay.EventFailed, To: []string{"kim@fourth.example"}, MessageID: "<14c5d75ce96.dfd.64b469@ismtpd-555>", Detail: "Expired"}},
		{"sendgrid:t7LEShmowp86DTdUW8M-GQ==", relay.DeliveryEvent{Kind: relay.EventDelayed, To: []string{"jane@customer.example"}, MessageID: "<14c5d75ce97.dfd.64b469@ismtpd-555>"}},
		{"sendgrid:rWVYmVk90MjZJ9iohOBa3w==", relay.DeliveryEvent{Kind: relay.EventDelivered, To: []string{"jane@customer.example"}, MessageID: "<14c5d75ce98.dfd.64b469@ismtpd-555>"}},
		{"sendgrid:37nvH5QBz858KGVYCM4uOA==", relay.DeliveryEvent{Kind: relay.EventComplained, Permanent: true, To: []string{"pat@fifth.example"}, MessageID: "<14c5d75ce99.dfd.64b469@ismtpd-555>"}},
		{"sendgrid:FOTFFO0ecsBE-zxFXfs6WA==", relay.DeliveryEvent{To: []string{"jane@customer.example"}}},
	}
	if len(b.Events) != len(want) {
		t.Fatalf("got %d events, want %d", len(b.Events), len(want))
	}
	for i, w := range want {
		if g := b.Events[i]; g.ID != w.ID || !sameEvent(g.Event, w.Event) || g.Event.From != "" {
			t.Errorf("event %d\n got %+v\nwant %+v", i, g, w)
		}
	}
	for _, reason := range []string{"Unsubscribed Address", "Spam Reporting Address", "Invalid"} {
		if ev := parseSendGrid(sendgridEvent{Event: "dropped", Reason: reason}); ev.Kind != relay.EventSuppressed || !ev.Permanent {
			t.Errorf("dropped %s: %+v", reason, ev)
		}
	}
	if ev := parseSendGrid(sendgridEvent{Event: "dropped", Reason: "Group Unsubscribe"}); ev.Permanent {
		t.Errorf("group unsubscribe stops the address: %+v", ev)
	}
}

func TestSendGridSignature(t *testing.T) {
	p := sendgridPair(t)
	r := newReceiver(t, SendGrid, p.b64)
	body := fixture(t, "sendgrid/batch.json")
	good := p.headers(t, body, testNow)

	// The body as SendGrid sent it, not re-serialised JSON.
	var v any
	_ = json.Unmarshal(body, &v)
	again, _ := json.Marshal(v)
	other := sendgridPair(t)
	noSig := good.Clone()
	noSig.Del("X-Twilio-Email-Event-Webhook-Signature")
	noTS := good.Clone()
	noTS.Del("X-Twilio-Email-Event-Webhook-Timestamp")
	otherTS := good.Clone()
	otherTS.Set("X-Twilio-Email-Event-Webhook-Timestamp", strconv.FormatInt(testNow.Unix()+1, 10))
	notB64 := good.Clone()
	notB64.Set("X-Twilio-Email-Event-Webhook-Signature", "!!!")
	cases := map[string]struct {
		h    http.Header
		body []byte
		want error
	}{
		"re-serialised": {good, again, ErrSignature},
		"changed body":  {good, []byte(strings.Replace(string(body), "bounce", "bounse", 1)), ErrSignature},
		"wrong key":     {other.headers(t, body, testNow), body, ErrSignature},
		"no signature":  {noSig, body, ErrSignature},
		"no timestamp":  {noTS, body, ErrSignature},
		"other ts":      {otherTS, body, ErrSignature},
		"not base64":    {notB64, body, ErrSignature},
		"stale":         {p.headers(t, body, testNow.Add(-11*time.Minute)), body, ErrStale},
		"future":        {p.headers(t, body, testNow.Add(11*time.Minute)), body, ErrStale},
		"not an array":  {p.headers(t, []byte(`{"event":"bounce"}`), testNow), []byte(`{"event":"bounce"}`), ErrMalformed},
	}
	for name, c := range cases {
		if _, err := r.Receive(context.Background(), c.h, c.body); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if _, err := r.Receive(context.Background(), good, body); err != nil {
		t.Fatalf("good: %v", err)
	}
}

func TestParseSendGridKeyForms(t *testing.T) {
	p := sendgridPair(t)
	if _, err := ParseSendGridKey("-----BEGIN PUBLIC KEY-----\n" + p.b64 + "\n-----END PUBLIC KEY-----\n"); err != nil {
		t.Fatalf("PEM form: %v", err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if _, err := ParseSendGridKey(base64.StdEncoding.EncodeToString(der)); err == nil {
		t.Fatal("P-384 key accepted")
	}
}

func TestMsgID(t *testing.T) {
	cases := map[string]string{
		"abc@example.com":     "<abc@example.com>",
		"<abc@example.com>":   "<abc@example.com>",
		" <abc@example.com> ": "<abc@example.com>",
		"":                    "",
		"883953f4-6105":       "",
		"a b@example.com":     "",
		"a<b@example.com":     "",
		"a@b\r\nBcc: x":       "",
		"é@example.com":       "",
	}
	for in, want := range cases {
		if got := msgID(in); got != want {
			t.Errorf("msgID(%q) = %q, want %q", in, got, want)
		}
	}
}
