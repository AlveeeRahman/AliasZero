package relay

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

type fakeSpam struct {
	v        SpamVerdict
	err      error
	from, to string
	env      SpamEnvelope
	calls    int
}

func (s *fakeSpam) Check(_ context.Context, env SpamEnvelope, _ []byte) (SpamVerdict, error) {
	s.calls++
	s.from, s.to, s.env = env.From, env.Rcpt, env
	return s.v, s.err
}

func (f *fixture) count(t *testing.T, kind string) int {
	t.Helper()
	n, err := f.relay.store.CountEvents(context.Background(), kind, "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSpamIsLabelledAndForwarded(t *testing.T) {
	f := newFixture(t)
	sc := &fakeSpam{v: SpamVerdict{Action: SpamAddHeader, Score: 9.5, Required: 6, Symbols: []string{"BAYES_SPAM", "bad\r\nX-Evil: 1", "URIBL_BLACK"}}}
	f.relay.cfg.Spam = sc
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail)))
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	if sc.calls != 1 || sc.from != envFrom || sc.to != "support@example.com" {
		t.Fatalf("check %d %q %q", sc.calls, sc.from, sc.to)
	}
	m := header(t, f.sender.out[0].raw)
	if m.Header.Get("X-Spam") != "Yes" {
		t.Fatalf("X-Spam %q", m.Header.Get("X-Spam"))
	}
	if got := m.Header.Get("X-AliasZero-Spam"); got != "score 9.50 of 6.00, add header, BAYES_SPAM URIBL_BLACK" {
		t.Fatalf("X-AliasZero-Spam %q", got)
	}
	if m.Header.Get("X-Evil") != "" {
		t.Fatal("a symbol name added a header")
	}
	if s := m.Header.Get("Subject"); !strings.HasPrefix(s, "[Spam] ") || !strings.Contains(s, "Question about GlassVGL") {
		t.Fatalf("Subject %q", s)
	}
	if f.count(t, "spam-labelled") != 1 {
		t.Fatal("not counted")
	}
}

func TestCleanMailIsNotLabelled(t *testing.T) {
	for _, action := range []string{SpamNoAction, SpamGreylist, ""} {
		f := newFixture(t)
		f.relay.cfg.Spam = &fakeSpam{v: SpamVerdict{Action: action, Score: 1, Required: 6}}
		if _, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail))); err != nil {
			t.Fatal(err)
		}
		m := header(t, f.sender.out[0].raw)
		if m.Header.Get("X-Spam") != "" || m.Header.Get("X-AliasZero-Spam") != "" || strings.HasPrefix(m.Header.Get("Subject"), "[Spam]") {
			t.Fatalf("%q: labelled %v", action, m.Header)
		}
	}
}

// The default policy labels even what rspamd would reject, so no customer
// mail is lost. The reject policy refuses it and the sender gets a bounce.
func TestRejectPolicy(t *testing.T) {
	v := SpamVerdict{Action: SpamReject, Score: 20, Required: 6}

	f := newFixture(t)
	f.relay.cfg.Spam = &fakeSpam{v: v}
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail))); err != nil || res != Forwarded {
		t.Fatalf("label policy: %v %v", res, err)
	}

	f = newFixture(t)
	f.relay.cfg.Spam = &fakeSpam{v: v}
	f.relay.cfg.SpamPolicy = SpamRefuse
	_, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail)))
	var rej Rejected
	if !errors.As(err, &rej) || !strings.Contains(rej.Reason, "spam") {
		t.Fatalf("reject policy: %v", err)
	}
	if len(f.sender.out) != 0 {
		t.Fatal("refused spam was forwarded")
	}
	if f.count(t, "spam-refused") != 1 {
		t.Fatal("not counted")
	}

	// Milder spam is still labelled under the reject policy.
	f = newFixture(t)
	f.relay.cfg.Spam = &fakeSpam{v: SpamVerdict{Action: SpamSoftReject, Score: 12, Required: 6}}
	f.relay.cfg.SpamPolicy = SpamRefuse
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail))); err != nil || res != Forwarded {
		t.Fatalf("soft reject: %v %v", res, err)
	}
	if header(t, f.sender.out[0].raw).Header.Get("X-Spam") != "Yes" {
		t.Fatal("soft reject not labelled")
	}
}

// A scanner that fails or is down never holds up support mail.
func TestFailedSpamCheckForwardsUnlabelled(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.Spam = &fakeSpam{err: errors.New("connection refused")}
	f.relay.cfg.SpamPolicy = SpamRefuse
	if res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(customerMail))); err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	if header(t, f.sender.out[0].raw).Header.Get("X-Spam") != "" {
		t.Fatal("unchecked mail labelled")
	}
	if f.count(t, eventSpamFailed) != 1 {
		t.Fatal("failure not counted")
	}
}

// Owner replies go to customers and are never scored.
func TestOwnerRepliesAreNotScored(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	sc := &fakeSpam{v: SpamVerdict{Action: SpamReject, Score: 20, Required: 6}}
	f.relay.cfg.Spam = sc
	f.relay.cfg.SpamPolicy = SpamRefuse
	if res, err := f.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", f.sign(t, ownerReply(token))); err != nil || res != Replied {
		t.Fatalf("reply %v %v", res, err)
	}
	if sc.calls != 0 {
		t.Fatal("owner reply was scored")
	}
}

func TestSubjectIsMarkedOnce(t *testing.T) {
	out := &Outgoing{Subject: "[Spam] hello"}
	SpamVerdict{Action: SpamRewriteSubject}.label(out)
	if out.Subject != "[Spam] hello" {
		t.Fatalf("%q", out.Subject)
	}
}

func TestSpamhausRefusalIsLoggedOnceAndCounted(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.relay.log = slog.New(slog.NewTextHandler(&buf, nil))
	f.relay.cfg.Spam = &fakeSpam{v: SpamVerdict{Action: SpamNoAction, Required: 15, ListRefused: ListOpenResolver}}
	for _, id := range []string{"c1", "c2"} {
		msg := strings.Replace(customerMail, "<c1@", "<"+id+"@", 1)
		res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", []byte(crlf(msg)))
		if err != nil || res != Forwarded {
			t.Fatalf("got %v %v", res, err)
		}
	}
	if n := strings.Count(buf.String(), "Spamhaus refused"); n != 1 {
		t.Fatalf("warned %d times: %s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "reason="+ListOpenResolver) {
		t.Fatalf("no reason: %s", buf.String())
	}
	if f.count(t, "spam-list-refused") != 2 {
		t.Fatal("not counted")
	}
	if m := header(t, f.sender.out[0].raw); m.Header.Get("X-Spam") != "" {
		t.Fatal("a refused list labelled the mail")
	}
}
