package mailhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"testing"
	"time"
)

// TestStalwartLive runs against a real Stalwart server. It is skipped unless
// ALIASZERO_TEST_STALWART_URL (http://127.0.0.1:... only), _USER, _SECRET
// and _SMTP (host:port of a plain SMTP listener) are set. It adds a domain,
// reads its zone, makes two mailboxes, delivers a mail to one over SMTP and
// reads it back over JMAP as that mailbox's owner.
func TestStalwartLive(t *testing.T) {
	base := os.Getenv("ALIASZERO_TEST_STALWART_URL")
	smtpAddr := os.Getenv("ALIASZERO_TEST_STALWART_SMTP")
	if base == "" || smtpAddr == "" {
		t.Skip("set ALIASZERO_TEST_STALWART_URL, _USER, _SECRET and _SMTP to test against a Stalwart server")
	}
	if err := CheckURL(base); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := &Stalwart{URL: base, User: os.Getenv("ALIASZERO_TEST_STALWART_USER"), Secret: os.Getenv("ALIASZERO_TEST_STALWART_SECRET")}
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("live%d.test", time.Now().Unix())
	id, err := s.EnsureDomain(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.EnsureDomain(ctx, domain)
	if err != nil || again != id {
		t.Fatalf("second EnsureDomain gave %q %v, want %q", again, err, id)
	}
	// Stalwart makes the DKIM keys in the background.
	var zone []Record
	for i := 0; i < 30 && !hasDKIM(zone); i++ {
		text, err := s.DomainZone(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		zone = ParseZone(text)
		if !hasDKIM(zone) {
			time.Sleep(time.Second)
		}
	}
	if !hasDKIM(zone) {
		t.Fatalf("no DKIM records in the zone after 30 seconds: %+v", zone)
	}
	checks := CheckZone(ctx, &fakeDNS{txt: map[string][]string{}, mx: nil}, domain, zone)
	required := 0
	for _, c := range checks {
		if c.Required {
			required++
		}
	}
	if required < 5 { // MX, SPF, DMARC and two DKIM keys
		t.Fatalf("want at least 5 required records, got %d: %+v", required, checks)
	}
	const pw = "Live-test-password-123"
	for _, local := range []string{"owner", "customer"} {
		if _, err := s.CreateMailbox(ctx, local, id, pw, 50<<20); err != nil {
			t.Fatalf("mailbox %s: %v", local, err)
		}
	}
	subject := fmt.Sprintf("live round trip %d", time.Now().UnixNano())
	msg := "From: customer@" + domain + "\r\nTo: owner@" + domain + "\r\nSubject: " + subject +
		"\r\nMessage-ID: <" + subject[len(subject)-8:] + "@" + domain + ">\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\n\r\nHello from the live test.\r\n"
	// Mail from outside, as the relay or any other server delivers it.
	msg = strings.Replace(msg, "From: customer@"+domain, "From: sender@outside.example", 1)
	if err := sendSMTP(smtpAddr, "sender@outside.example", []string{"owner@" + domain}, []byte(msg)); err != nil {
		t.Fatalf("SMTP delivery: %v", err)
	}
	var got string
	for i := 0; i < 20 && got == ""; i++ {
		got = findSubject(t, base, "owner@"+domain, pw, subject)
		if got == "" {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if got != subject {
		t.Fatalf("mail did not reach the mailbox")
	}
}

// findSubject signs in as a mailbox and looks for a message by subject.
func findSubject(t *testing.T, base, user, pw, subject string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(base, "/")+"/.well-known/jmap", nil)
	req.SetBasicAuth(user, pw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var sess struct {
		PrimaryAccounts map[string]string `json:"primaryAccounts"`
		APIURL          string            `json:"apiUrl"`
	}
	err = json.NewDecoder(resp.Body).Decode(&sess)
	resp.Body.Close()
	acct := sess.PrimaryAccounts["urn:ietf:params:jmap:mail"]
	if err != nil || acct == "" {
		t.Fatalf("JMAP session for %s: %v", user, err)
	}
	body := fmt.Sprintf(`{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[
		["Email/query",{"accountId":%q,"filter":{"subject":%q}},"q"],
		["Email/get",{"accountId":%q,"#ids":{"resultOf":"q","name":"Email/query","path":"/ids"},"properties":["subject"]},"g"]]}`, acct, subject, acct)
	req, _ = http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+"/jmap/", strings.NewReader(body))
	req.SetBasicAuth(user, pw)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r struct {
		MethodResponses [][]json.RawMessage `json:"methodResponses"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil || len(r.MethodResponses) != 2 {
		return ""
	}
	var list struct {
		List []struct {
			Subject string `json:"subject"`
		} `json:"list"`
	}
	_ = json.Unmarshal(r.MethodResponses[1][1], &list)
	for _, m := range list.List {
		if m.Subject == subject {
			return m.Subject
		}
	}
	return ""
}

// sendSMTP delivers like a mail server does, greeting with a full host name
// (Stalwart refuses "localhost", which net/smtp.SendMail uses).
func sendSMTP(addr, from string, to []string, msg []byte) error {
	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("relay.aliaszero-test.example"); err != nil {
		return err
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, r := range to {
		if err := c.Rcpt(r); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// TestStalwartLiveSendLimit checks on a real Stalwart server that the
// sending limit counts each signed-in mailbox on its own and leaves mail from
// outside alone. It also needs ALIASZERO_TEST_STALWART_SUBMIT, the host:port
// of a listener that takes AUTH PLAIN (on 127.0.0.1 only, as net/smtp
// sends a password in the clear only to this machine).
func TestStalwartLiveSendLimit(t *testing.T) {
	base := os.Getenv("ALIASZERO_TEST_STALWART_URL")
	smtpAddr := os.Getenv("ALIASZERO_TEST_STALWART_SMTP")
	submit := os.Getenv("ALIASZERO_TEST_STALWART_SUBMIT")
	if base == "" || smtpAddr == "" || submit == "" {
		t.Skip("set ALIASZERO_TEST_STALWART_URL, _USER, _SECRET, _SMTP and _SUBMIT to test the sending limit against a Stalwart server")
	}
	if err := CheckURL(base); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := &Stalwart{URL: base, User: os.Getenv("ALIASZERO_TEST_STALWART_USER"), Secret: os.Getenv("ALIASZERO_TEST_STALWART_SECRET")}
	const limit = 2
	if err := s.EnsureSendLimit(ctx, limit); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.EnsureSendLimit(context.Background(), 20) })
	domain := fmt.Sprintf("limit%d.test", time.Now().UnixNano())
	id, err := s.EnsureDomain(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	const pw = "Live-test-password-123"
	for _, local := range []string{"first", "second"} {
		if _, err := s.CreateMailbox(ctx, local, id, pw, 50<<20); err != nil {
			t.Fatalf("mailbox %s: %v", local, err)
		}
	}
	send := func(local string, n int) error {
		time.Sleep(1100 * time.Millisecond)
		addr := local + "@" + domain
		msg := fmt.Sprintf("From: %s\r\nTo: first@%s\r\nSubject: limit %d\r\nDate: %s\r\nMessage-ID: <limit%d.%d@%s>\r\n\r\nHello.\r\n",
			addr, domain, n, time.Now().Format(time.RFC1123Z), n, time.Now().UnixNano(), domain)
		host, _, _ := strings.Cut(submit, ":")
		c, err := smtp.Dial(submit)
		if err != nil {
			return err
		}
		defer c.Close()
		if err := c.Hello("client.aliaszero-test.example"); err != nil {
			return err
		}
		if err := c.Auth(smtp.PlainAuth("", addr, pw, host)); err != nil {
			t.Fatalf("sign in as %s: %v", addr, err)
		}
		if err := c.Mail(addr); err != nil {
			return err
		}
		if err := c.Rcpt("first@" + domain); err != nil {
			return err
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(msg)); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return c.Quit()
	}
	for n := 1; n <= limit; n++ {
		if err := send("second", n); err != nil {
			t.Fatalf("message %d of %d refused: %v", n, limit, err)
		}
	}
	err = send("second", limit+1)
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code/100 != 4 {
		t.Fatalf("message over the limit: want a 4xx refusal, got %v", err)
	}
	// Another mailbox has its own count.
	if err := send("first", 1); err != nil {
		t.Fatalf("a second mailbox shares the first one's count: %v", err)
	}
	// Mail from outside isn't signed in and isn't counted. The pause keeps
	// clear of Stalwart's default limit on new sessions from one address.
	for n := 0; n < limit+1; n++ {
		time.Sleep(1100 * time.Millisecond)
		msg := fmt.Sprintf("From: sender@outside.example\r\nTo: second@%s\r\nSubject: outside %d\r\nDate: %s\r\nMessage-ID: <out%d.%d@outside.example>\r\n\r\nHello.\r\n",
			domain, n, time.Now().Format(time.RFC1123Z), n, time.Now().UnixNano())
		if err := sendSMTP(smtpAddr, "sender@outside.example", []string{"second@" + domain}, []byte(msg)); err != nil {
			t.Fatalf("mail from outside %d refused: %v", n, err)
		}
	}
}
