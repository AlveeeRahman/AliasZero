package aliaszero

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testSecret = "aliaszero-dev-secret-do-not-use-in-production"

// The vector the Go server, the Worker and the other clients all check.
func TestSignatureMatchesTheSharedVector(t *testing.T) {
	b, err := os.ReadFile("../../internal/server/testdata/signature.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Body, From, Secret, Signature, To, Ts string }
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if got := Sign(v.Secret, v.Ts, v.From, v.To, []byte(v.Body)); got != v.Signature {
		t.Fatalf("Sign = %s, want %s", got, v.Signature)
	}
	ts, _ := strconv.ParseInt(v.Ts, 10, 64)
	if !VerifySignature(v.Secret, v.Ts, v.From, v.To, v.Signature, []byte(v.Body), time.Unix(ts+60, 0)) {
		t.Fatal("VerifySignature refused the shared vector")
	}
	if VerifySignature(v.Secret, v.Ts, v.From, v.To, v.Signature, []byte(v.Body), time.Unix(ts+301, 0)) {
		t.Fatal("VerifySignature took a timestamp outside the five minute window")
	}
	if VerifySignature(v.Secret, v.Ts, v.From, v.To, v.Signature, []byte(v.Body+"x"), time.Unix(ts, 0)) {
		t.Fatal("VerifySignature took a changed body")
	}
}

func TestContactChecksMatchTheOtherClients(t *testing.T) {
	cases := []struct {
		in    Contact
		field string
	}{
		{Contact{Email: "a@b.example", Message: "m"}, "name"},
		{Contact{Name: "a", Email: "not-an-address", Message: "m"}, "email"},
		{Contact{Name: "a", Email: "a@b", Message: "m"}, "email"},
		{Contact{Name: "a", Email: "a@b.example"}, "message"},
		{Contact{Name: strings.Repeat("x", 101), Email: "a@b.example", Message: "m"}, "name"},
		{Contact{Name: "a", Email: "a@b.example", Message: "m", Subject: strings.Repeat("s", 201)}, "subject"},
		{Contact{Name: "a", Email: "a@b.example", Message: "m", Fields: map[string]string{"": "v"}}, "fields"},
	}
	for _, c := range cases {
		if e := c.in.Clean().Errors(); e[c.field] == "" {
			t.Errorf("%+v: want an error on %q, got %v", c.in, c.field, e)
		}
	}
	ok := Contact{Name: "Jané", Email: "jane@customer.example", Message: "hi"}
	if e := ok.Clean().Errors(); e != nil {
		t.Fatalf("good input refused: %v", e)
	}
}

func TestCleanLineStopsHeaderInjection(t *testing.T) {
	got := CleanLine("Jane\r\nBcc: victim@example.com x\x00")
	if strings.ContainsAny(got, "\r\n\x00 ") {
		t.Fatalf("line breaks or control characters left in %q", got)
	}
	m := BuildContactMessage(Contact{Name: "Jane\r\nBcc: v@example.com", Email: "jane@customer.example",
		Subject: "hi\nBcc: v@example.com", Message: "m"}.Clean(), BuildOptions{To: "support@example.com"})
	msg, err := mail.ReadMessage(strings.NewReader(string(m.Raw)))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("Bcc") != "" {
		t.Fatal("a Bcc header got into the message")
	}
}

func TestBuiltMessageParses(t *testing.T) {
	when := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	m := BuildContactMessage(Contact{Name: `Jané "J" Doe`, Email: "jane@customer.example", Subject: "Résumé ✓",
		Message: "Hello\nfrom Go", Fields: map[string]string{"plan": "pro", "company": "Acme"}},
		BuildOptions{To: "support@example.com", Date: when})
	msg, err := mail.ReadMessage(strings.NewReader(string(m.Raw)))
	if err != nil {
		t.Fatal(err)
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil || from.Name != `Jané "J" Doe` || from.Address != "jane@customer.example" {
		t.Fatalf("From = %+v, %v", from, err)
	}
	subj, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if subj != "Résumé ✓" {
		t.Fatalf("Subject = %q", subj)
	}
	if msg.Header.Get("Message-ID") != m.MessageID || !strings.HasSuffix(m.MessageID, "@example.com>") {
		t.Fatalf("Message-ID = %q", m.MessageID)
	}
	if d, _ := msg.Header.Date(); !d.Equal(when) {
		t.Fatalf("Date = %v", d)
	}
	body, _ := io.ReadAll(msg.Body)
	text := decodeB64(t, string(body))
	if !strings.Contains(text, "Hello\r\nfrom Go") || !strings.Contains(text, "company: Acme\r\nplan: pro") {
		t.Fatalf("body = %q", text)
	}
	if m.EnvelopeFrom != "jane@customer.example" || m.EnvelopeTo != "support@example.com" {
		t.Fatalf("envelope = %s -> %s", m.EnvelopeFrom, m.EnvelopeTo)
	}
}

// fakeRelay checks every post the way the real server does, then answers.
func fakeRelay(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			io.WriteString(w, "ok\n")
			return
		}
		raw, _ := io.ReadAll(r.Body)
		h := r.Header
		if h.Get("Content-Type") != "message/rfc822" || !VerifySignature(testSecret, h.Get("X-AliasZero-Timestamp"),
			h.Get("X-AliasZero-From"), h.Get("X-AliasZero-To"), h.Get("X-AliasZero-Signature"), raw, time.Now()) {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"bad signature"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
}

func newClient(t *testing.T, endpoint string) *Client {
	t.Helper()
	c, err := New(Config{Endpoint: endpoint, Secret: testSecret, SupportAddress: "support@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewRefusesBadSettings(t *testing.T) {
	for _, cfg := range []Config{
		{Secret: testSecret},
		{Endpoint: "ftp://x/inbound", Secret: testSecret},
		{Endpoint: "http://127.0.0.1/inbound", Secret: "short"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) accepted bad settings", cfg)
		}
	}
	c := newClient(t, "http://127.0.0.1:8090/inbound")
	if strings.Contains(c.String(), testSecret) {
		t.Fatal("String() shows the secret")
	}
}

func TestPlainHTTPWarning(t *testing.T) {
	if PlainHTTPWarning("http://127.0.0.1:8090/inbound") != "" || PlainHTTPWarning("http://localhost/inbound") != "" ||
		PlainHTTPWarning("https://relay.example.com/inbound") != "" {
		t.Fatal("warned for a safe endpoint")
	}
	if PlainHTTPWarning("http://relay.example.com/inbound") == "" {
		t.Fatal("no warning for plain http to another machine")
	}
}

func TestSubmitContactSendsASignedMessage(t *testing.T) {
	srv := fakeRelay(t, 200, `{"status":"forwarded"}`)
	defer srv.Close()
	c := newClient(t, srv.URL+"/inbound")
	r, err := c.SubmitContact(context.Background(), Contact{Name: "Jane", Email: "jane@customer.example", Message: "hi"}, SubmitOptions{})
	if err != nil || r.Status != "forwarded" || r.MessageID == "" {
		t.Fatalf("SubmitContact = %+v, %v", r, err)
	}
	if !c.Health(context.Background()) {
		t.Fatal("Health = false")
	}
}

func TestHoneypotSendsNothing(t *testing.T) {
	c := newClient(t, "http://127.0.0.1:1/inbound")
	r, err := c.SubmitContact(context.Background(), Contact{Name: "b", Email: "b@b.example", Message: "m", Website: "x"}, SubmitOptions{})
	if err != nil || r.Status != "ignored" {
		t.Fatalf("honeypot: %+v, %v", r, err)
	}
}

func TestErrorKinds(t *testing.T) {
	cases := []struct {
		code int
		body string
		kind error
	}{
		{422, `{"reject":"unknown support address"}`, ErrRejected},
		{413, `{"reject":"message too large"}`, ErrRejected},
		{400, `{"error":"bad"}`, ErrBadRequest},
		{503, `{"error":"daily limit"}`, ErrTemporary},
	}
	for _, tc := range cases {
		srv := fakeRelay(t, tc.code, tc.body)
		_, err := newClient(t, srv.URL+"/inbound").Send(context.Background(), []byte("x"), "support@example.com", "a@b.example")
		srv.Close()
		var e *Error
		if !errors.As(err, &e) || !errors.Is(err, tc.kind) || e.HTTPStatus != tc.code {
			t.Errorf("HTTP %d: got %v, want %v", tc.code, err, tc.kind)
		}
	}
	srv := fakeRelay(t, 200, `{"status":"forwarded"}`)
	defer srv.Close()
	bad, _ := New(Config{Endpoint: srv.URL + "/inbound", Secret: strings.Repeat("z", 32)})
	if _, err := bad.Send(context.Background(), []byte("x"), "support@example.com", ""); !errors.Is(err, ErrAuth) {
		t.Errorf("wrong secret: got %v, want ErrAuth", err)
	}
	down := newClient(t, "http://127.0.0.1:1/inbound")
	if _, err := down.Send(context.Background(), []byte("x"), "support@example.com", ""); !errors.Is(err, ErrTemporary) {
		t.Errorf("unreachable: got %v, want ErrTemporary", err)
	}
}

func post(t *testing.T, h http.Handler, ctype, body string, hdr map[string]string) (int, Response) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://site.example/api/contact", strings.NewReader(body))
	req.Header.Set("Content-Type", ctype)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out Response
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestContactHandlerAnswersLikeTheOtherClients(t *testing.T) {
	srv := fakeRelay(t, 200, `{"status":"forwarded"}`)
	defer srv.Close()
	h := newClient(t, srv.URL+"/inbound").ContactHandler(HandlerOptions{AllowedOrigins: []string{"https://www.example.com"}})

	if code, out := post(t, h, "application/json", `{"name":"Jane","email":"jane@customer.example","message":"hi"}`, nil); code != 200 || !out.OK || out.Status != "forwarded" {
		t.Errorf("JSON: %d %+v", code, out)
	}
	if code, out := post(t, h, "application/x-www-form-urlencoded", "name=Jane&email=jane%40customer.example&message=hi", nil); code != 200 || !out.OK {
		t.Errorf("form: %d %+v", code, out)
	}
	if code, out := post(t, h, "application/json", `{"name":"","email":"x","message":""}`, nil); code != 400 || out.Errors["email"] == "" {
		t.Errorf("bad input: %d %+v", code, out)
	}
	if code, _ := post(t, h, "text/plain", "hi", nil); code != 415 {
		t.Errorf("text/plain: %d", code)
	}
	if code, _ := post(t, h, "application/json", `{"name":"Jane","email":"jane@customer.example","message":"hi"}`, map[string]string{"Origin": "https://evil.example"}); code != 403 {
		t.Errorf("foreign origin: %d", code)
	}
	if code, _ := post(t, h, "application/json", `{"name":"Jane","email":"jane@customer.example","message":"hi"}`, map[string]string{"Origin": "https://site.example"}); code != 200 {
		t.Errorf("same-site origin behind a TLS proxy: %d", code)
	}
	if code, _ := post(t, h, "application/json", `{"message":"`+strings.Repeat("x", 70<<10)+`"}`, nil); code != 413 {
		t.Errorf("large body: %d", code)
	}

	down := newClient(t, "http://127.0.0.1:1/inbound").ContactHandler(HandlerOptions{})
	code, out := post(t, down, "application/json", `{"name":"Jane","email":"jane@customer.example","message":"hi"}`, nil)
	if code != 502 || strings.Contains(out.Error, "127.0.0.1") {
		t.Errorf("relay down: %d %+v (details must stay out of the answer)", code, out)
	}
}

func TestContactHandlerKeepsTheRefusalReasonOutOfTheAnswer(t *testing.T) {
	srv := fakeRelay(t, 422, `{"reject":"private.example refused the message over Line: 550 5.1.1 owner@private.example unknown"}`)
	defer srv.Close()
	var logged error
	h := newClient(t, srv.URL+"/inbound").ContactHandler(HandlerOptions{OnResult: func(_ *http.Request, _ Response, err error) { logged = err }})
	code, out := post(t, h, "application/json", `{"name":"Jane","email":"jane@customer.example","message":"hi"}`, nil)
	if code != http.StatusUnprocessableEntity || out.Error != refused || strings.Contains(out.Error, "private.example") {
		t.Errorf("refusal: %d %+v", code, out)
	}
	if logged == nil || !strings.Contains(logged.Error(), "private.example") {
		t.Errorf("the reason must reach OnResult, got %v", logged)
	}
}

// Runs against the real server code when scripts/ci.sh starts cmd/aliaszero-devserver.
func TestAgainstTheDevServer(t *testing.T) {
	dev := os.Getenv("ALIASZERO_DEV_URL")
	if dev == "" {
		t.Skip("set ALIASZERO_DEV_URL to run against cmd/aliaszero-devserver")
	}
	http.Post(dev+"/_dev/reset", "text/plain", nil)
	c, err := New(Config{Endpoint: dev + "/inbound", Secret: "aliaszero-dev-secret-do-not-use-in-production", SupportAddress: "support@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Health(context.Background()) {
		t.Fatal("dev server is not healthy")
	}
	r, err := c.SubmitContact(context.Background(), Contact{Name: "Jané Doe", Email: "jane@customer.example", Subject: "Résumé ✓", Message: "Hello from Go"}, SubmitOptions{})
	if err != nil || r.Status != "forwarded" {
		t.Fatalf("SubmitContact = %+v, %v", r, err)
	}
	res, err := http.Get(dev + "/_dev/outbox")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out []struct{ Rcpt, Raw string }
	json.NewDecoder(res.Body).Decode(&out)
	if len(out) != 1 {
		t.Fatalf("outbox has %d messages", len(out))
	}
	msg, err := mail.ReadMessage(strings.NewReader(out[0].Raw))
	if err != nil {
		t.Fatal(err)
	}
	rt, _ := mail.ParseAddress(msg.Header.Get("Reply-To"))
	if rt == nil || !strings.HasPrefix(rt.Address, "reply+") || !strings.HasSuffix(rt.Address, "@example.com") {
		t.Fatalf("Reply-To = %v", rt)
	}
	from, _ := mail.ParseAddress(msg.Header.Get("From"))
	if from == nil || strings.Join(strings.Fields(from.Name), " ") != "Jané Doe (jane@customer.example) via Example Support" {
		t.Fatalf("From = %v", from)
	}
	// The forward has its own Message-ID, with the id the client got back last
	// in References, so the owner's reply still answers that id.
	refs := strings.Fields(msg.Header.Get("References"))
	if len(refs) == 0 || refs[len(refs)-1] != r.MessageID || msg.Header.Get("Message-ID") == r.MessageID {
		t.Fatalf("Message-ID %q, References %q, want %q last in References", msg.Header.Get("Message-ID"), msg.Header.Get("References"), r.MessageID)
	}
	if _, err := c.SubmitContact(context.Background(), Contact{Name: "a", Email: "a@b.example", Message: "m"}, SubmitOptions{To: "nobody@example.com"}); !errors.Is(err, ErrRejected) {
		t.Fatalf("unknown support address: got %v, want ErrRejected", err)
	}
}

func TestStartAddressMatchesTheOtherClients(t *testing.T) {
	cases := map[string]string{
		"Jane <Jane.Doe@Example.org>":   "reply+new.jane.doe=example.org@example.com",
		"d.sample@acme-nord.de.example": "reply+new.d.sample=acme-nord.de.example@example.com",
		"not an address":                "",
		"":                              "",
	}
	for in, want := range cases {
		if got := StartAddress("reply+", "example.com", in); got != want {
			t.Errorf("StartAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStartAddressAsNamesTheSupportAddress(t *testing.T) {
	cases := map[[2]string]string{
		{"Jane <Jane.Doe@Example.org>", "Founder"}: "reply+new.jane.doe=example.org=founder@example.com",
		{"jane@example.org", ""}:                   "reply+new.jane=example.org@example.com",
		{"jane@example.org", "a@b"}:                "",
		{"jane@example.org", "x=y"}:                "",
		{"not an address", "founder"}:              "",
	}
	for in, want := range cases {
		if got := StartAddressAs("reply+", "example.com", in[0], in[1]); got != want {
			t.Errorf("StartAddressAs(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestSubjectStartMatchesTheOtherClients(t *testing.T) {
	cases := map[[2]string]string{
		{"j@" + strings.Repeat("a.", 150) + "example", "Hi"}:    "", // longer than mail allows
		{"Jane <Jane.Doe@Example.org>", "Your listing is live"}: "jane.doe@example.org: Your listing is live",
		{"d.sample@acme-nord.de.example", " Hi\r\n"}:            "d.sample@acme-nord.de.example: Hi",
		{"not an address", "Hi"}:                                "",
		{"", "Hi"}:                                              "",
	}
	for in, want := range cases {
		if got := SubjectStart(in[0], in[1]); got != want {
			t.Errorf("SubjectStart(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

// Shared with the TypeScript, Python and PHP tests: RFC 5321 section
// 4.5.3.1 limits a local part to 64 octets and an address to 254, in octets,
// not characters.
func TestStartAddressKeepsRFC5321OctetLimits(t *testing.T) {
	x := func(n int) string { return strings.Repeat("x", n) }
	cases := []struct{ customer, as, want string }{
		{"jane@" + x(41) + ".example", "", "reply+new.jane=" + x(41) + ".example@example.com"}, // local part 64 octets
		{"jane@" + x(42) + ".example", "", ""},                                                 // 65
		{strings.Repeat("ö", 20) + "@" + x(15) + ".example", "", ""},                           // 54 characters, 74 octets
		{"jane@" + x(36) + ".example", "", "reply+new.jane=" + x(36) + ".example@example.com"},
		{"jane@" + x(36) + ".example", "founder", ""}, // "=founder" makes it 67
		{strings.Repeat("a", 60) + "@" + strings.Repeat("b", 61) + ".example", "", ""},
	}
	for _, c := range cases {
		if got := StartAddressAs("reply+", "example.com", c.customer, c.as); got != c.want {
			t.Errorf("StartAddressAs(%q, %q) = %q, want %q", c.customer, c.as, got, c.want)
		}
	}
	for in, want := range map[string]string{
		strings.Repeat("e", 64) + "@x.example":          strings.Repeat("e", 64) + "@x.example: Hi",
		strings.Repeat("e", 65) + "@x.example":          "",
		strings.Repeat("ö", 130) + "@x.example":         "", // 140 characters, 270 octets
		"jane@" + strings.Repeat("ö", 130) + ".example": "", // 143 characters, 273 octets
	} {
		if got := SubjectStart(in, "Hi"); got != want {
			t.Errorf("SubjectStart(%.30q...) = %q, want %q", in, got, want)
		}
	}
}

// A contact form must not send as the support domain itself: the relay
// takes such mail for its own and drops it, so the visitor would lose it.
func TestAContactFromTheSupportDomainIsRefused(t *testing.T) {
	c := newClient(t, "http://127.0.0.1:1/inbound")
	for _, email := range []string{"support@example.com", "anyone@EXAMPLE.COM", "x@example.com."} {
		_, err := c.SubmitContact(context.Background(), Contact{Name: "Eve", Email: email, Message: "m"}, SubmitOptions{To: "support@example.com"})
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Errors["email"] != "Please enter your own email address." {
			t.Errorf("%s: got %v", email, err)
		}
	}
}

func TestVerifySignatureRefusesOddInput(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, ts := range []string{"²", "1800000000\n", "+1800000000", "１８００"} {
		if VerifySignature("k", ts, "a@x.test", "s@x.test", strings.Repeat("0", 64), []byte("x"), now) {
			t.Errorf("timestamp %q accepted", ts)
		}
	}
	if VerifySignature("k", "1800000000", "a@x.test", "s@x.test", strings.Repeat("é", 64), []byte("x"), now) {
		t.Error("a non-ASCII signature accepted")
	}
}
