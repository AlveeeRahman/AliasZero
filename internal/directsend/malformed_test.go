package directsend

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
	"github.com/AlveeeRahman/AliasZero/internal/outqueue"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// malformed are address headers with no single reading. Each must end as a
// final refusal that the relay bounces or the queue reports, never sent.
var malformed = map[string]string{
	"missing closing quote":       "To: \"unbalanced <jo@bücher.example>\r\n",
	"unclosed comment":            "Cc: jo@(note bücher.example\r\n",
	"unclosed angle bracket":      "To: Jo <jo@bücher.example\r\n",
	"invalid Unicode domain":      "To: jo@-bücher.example\r\n",
	"no domain":                   "Reply-To: jo@\r\n",
	"two From fields":             "From: other@relay.example\r\n",
	"semicolon between addresses": "To: a@bü.example; c@d.example\r\n",
	"a line that is not a field":  "not a field\r\n",
}

// repaired can be read one way only. Each is sent, with the domain in
// ASCII.
var repaired = map[string]string{
	"obsolete fold after the @": "To: jo@\r\n bücher.example\r\n",
	"space after the @":         "To: jo@ bücher.example\r\n",
	"comment after the @":       "To: jo@(note) bücher.example\r\n",
	"Unicode domain":            "To: Jo <jo@bücher.example>\r\n",
}

const plainHead = "From: Support <reply+abc@relay.example>\r\nSubject: hello\r\nDate: Wed, 16 Dec 2026 21:00:00 +0000\r\nMessage-ID: <1@relay.example>\r\n"

func withHeader(field string) []byte {
	head := plainHead
	if !strings.HasPrefix(field, "To:") {
		head += "To: someone@mail.example\r\n"
	}
	return []byte(head + field + "\r\nHi there.\r\n")
}

// direct and exit mode: the same Sender, with Dial set in exit mode.
func modes(t *testing.T) map[string]func() (*Sender, *mx, *atomic.Int32) {
	return map[string]func() (*Sender, *mx, *atomic.Int32){
		"direct": func() (*Sender, *mx, *atomic.Int32) {
			cert, pool := testCert(t)
			m := newMX(t, cert, &mx{starttls: true})
			return &Sender{HelloName: "relay.example", Resolver: oneMX(m.port), Port: m.port, LocalOK: true, RootCAs: pool}, m, new(atomic.Int32)
		},
		"exit": func() (*Sender, *mx, *atomic.Int32) {
			cert, pool := testCert(t)
			m := newMX(t, cert, &mx{starttls: true})
			dials := new(atomic.Int32)
			var d net.Dialer
			return &Sender{HelloName: "relay.example", Resolver: oneMX(m.port), Port: m.port, LocalOK: true, RootCAs: pool,
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dials.Add(1)
					return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", m.port))
				}}, m, dials
		},
	}
}

func TestMalformedAddressHeadersAreRefusedForGoodInDirectAndExitMode(t *testing.T) {
	for mode, setup := range modes(t) {
		for name, field := range malformed {
			s, m, dials := setup()
			err := s.Send(context.Background(), "reply+abc@relay.example", "someone@mail.example", withHeader(field))
			if !outqueue.Permanent(err) {
				t.Errorf("%s, %s: got %v, want a final refusal", mode, name, err)
			}
			if _, got := m.received(); got || dials.Load() != 0 {
				t.Errorf("%s, %s: a connection was made or the mail went out", mode, name)
			}
		}
	}
}

func TestRepairedAddressHeadersAreDeliveredInDirectAndExitMode(t *testing.T) {
	for mode, setup := range modes(t) {
		for name, field := range repaired {
			s, m, dials := setup()
			if err := s.Send(context.Background(), "reply+abc@relay.example", "someone@mail.example", withHeader(field)); err != nil {
				t.Errorf("%s, %s: %v", mode, name, err)
				continue
			}
			data, got := m.received()
			if !got || !strings.Contains(string(data), "jo@xn--bcher-kva.example") || strings.Contains(string(data), "bücher") {
				t.Errorf("%s, %s: delivered %v %q", mode, name, got, data)
			}
			if mode == "exit" && dials.Load() == 0 {
				t.Errorf("%s, %s: the exit dialer was not used", mode, name)
			}
		}
	}
}

// Go's mail parser hands a quoted local part back without its quotes. The
// sender quotes it again, so "john doe"@... still goes out as one valid path
// and is delivered rather than bounced or split.
func TestAQuotedLocalPartIsDeliveredQuoted(t *testing.T) {
	for mode, setup := range modes(t) {
		s, m, _ := setup()
		if err := s.Send(context.Background(), "reply+abc@relay.example", "john doe@mail.example", withHeader("To: <john doe@mail.example>\r\n")); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		m.mu.Lock()
		env := strings.Join(m.envelope, "\n")
		m.mu.Unlock()
		if !strings.Contains(env, `RCPT TO:<"john doe"@mail.example>`) {
			t.Errorf("%s: envelope %q", mode, env)
		}
		if data, _ := m.received(); !strings.Contains(string(data), "john doe@mail.example") {
			t.Errorf("%s: delivered %q", mode, data)
		}
	}
}

func TestAnEnvelopeAddressThatCouldCarryAParameterIsRefusedBeforeConnecting(t *testing.T) {
	for mode, setup := range modes(t) {
		s, m, dials := setup()
		for _, rcpt := range []string{"someone@mail.example> NOTIFY=SUCCESS", "someone@mail.example>\r\nRSET"} {
			if err := s.Send(context.Background(), "reply+abc@relay.example", rcpt, withHeader("")); !outqueue.Permanent(err) {
				t.Errorf("%s, %q: got %v", mode, rcpt, err)
			}
		}
		if err := s.Send(context.Background(), "x@relay.example> RET=FULL", "someone@mail.example", withHeader("")); !outqueue.Permanent(err) {
			t.Errorf("%s, bad sender: got %v", mode, err)
		}
		if _, got := m.received(); got || dials.Load() != 0 {
			t.Errorf("%s: a connection was made", mode)
		}
	}
}

type queueStore struct {
	mu sync.Mutex
	m  map[string]*store.Queued
}

func (s *queueStore) Enqueue(_ context.Context, from, rcpt string, raw []byte, lastErr string, next time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[rcpt] = &store.Queued{ID: rcpt, From: from, Rcpt: rcpt, Raw: raw, Created: next, Next: next, Tries: 1, LastError: lastErr}
	return rcpt, nil
}
func (s *queueStore) DueQueued(_ context.Context, t time.Time, _ int) ([]store.Queued, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Queued
	for _, q := range s.m {
		if !q.Next.After(t) {
			out = append(out, *q)
		}
	}
	return out, nil
}
func (s *queueStore) Requeue(_ context.Context, id, lastErr string, next time.Time, notified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id].Tries++
	s.m[id].Next, s.m[id].LastError, s.m[id].Notified = next, lastErr, notified
	return nil
}
func (s *queueStore) Postpone(_ context.Context, id string, next time.Time, notified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id].Next, s.m[id].Notified = next, notified
	return nil
}
func (s *queueStore) Dequeue(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}

// On the first try a refusal goes back to the relay to bounce and is not
// queued. Mail already queued, for example by an earlier version, that is
// refused on a later try is given up with a notice to the sender, or for an
// owner's mail stopped with the copy kept and the owner told. Nothing is
// left due in the queue.
func TestNoMalformedMailIsLostOrLeftInTheQueue(t *testing.T) {
	ctx := context.Background()
	for mode, setup := range modes(t) {
		for name, field := range malformed {
			s, m, _ := setup()
			st := &queueStore{m: map[string]*store.Queued{}}
			var notices []outqueue.Notice
			q := &outqueue.Queue{Next: s, Store: st,
				Keep: func(rcpt string) bool { return rcpt == "owner@mail.example" },
				Late: func(_ context.Context, _ store.Queued, n outqueue.Notice, _ error) { notices = append(notices, n) },
			}
			raw := withHeader(field)
			if err := q.Send(ctx, "reply+abc@relay.example", "someone@mail.example", raw); !outqueue.Permanent(err) || len(st.m) != 0 {
				t.Errorf("%s, %s: first try got %v, queue %v", mode, name, err, st.m)
			}
			past := time.Now().Add(-time.Minute)
			st.Enqueue(ctx, "reply+abc@relay.example", "someone@mail.example", raw, "421 try later", past)
			st.Enqueue(ctx, "reply+abc@relay.example", "owner@mail.example", raw, "421 try later", past)
			if sent, err := q.RunOnce(ctx); sent != 0 || err != nil {
				t.Errorf("%s, %s: RunOnce sent %d, %v", mode, name, sent, err)
			}
			if st.m["someone@mail.example"] != nil {
				t.Errorf("%s, %s: the customer's mail stayed queued", mode, name)
			}
			kept := st.m["owner@mail.example"]
			if kept == nil || !kept.Next.Equal(outqueue.Stopped) || !kept.Notified {
				t.Errorf("%s, %s: owner's mail %+v", mode, name, kept)
			}
			if len(notices) != 2 || !(notices[0] == outqueue.Failed && notices[1] == outqueue.StoppedKept || notices[0] == outqueue.StoppedKept && notices[1] == outqueue.Failed) {
				t.Errorf("%s, %s: notices %v, want one Failed and one StoppedKept", mode, name, notices)
			}
			if due, _ := st.DueQueued(ctx, time.Now().AddDate(1, 0, 0), 100); len(due) != 0 {
				t.Errorf("%s, %s: %d mails still due", mode, name, len(due))
			}
			if _, got := m.received(); got {
				t.Errorf("%s, %s: the malformed mail went out", mode, name)
			}
		}
	}
}

// A recipient domain that can't be a host name has no policy URL. It is
// sent as for a domain without MTA-STS, not dropped or held.
func TestADomainThatIsNotAHostNameHasNoPolicy(t *testing.T) {
	s := &Sender{HTTP: &http.Client{Transport: failingTransport{t}}}
	for _, d := range []string{"[192.0.2.1]", "a_b.example", "evil.example:443"} {
		p, failed, err := s.policy(context.Background(), d)
		if err != nil || failed || p.Mode != mtasts.ModeNone {
			t.Errorf("%q: %+v %v %v", d, p, failed, err)
		}
	}
}

// The sender's address goes out in wire form too: an ASCII domain, so a
// server without SMTPUTF8 takes it.
func TestAUnicodeSenderDomainGoesOutInASCII(t *testing.T) {
	for mode, setup := range modes(t) {
		s, m, _ := setup()
		if err := s.Send(context.Background(), "reply+abc@relay.example", "someone@mail.example", withHeader("To: someone@mail.example\r\n")); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		m.mu.Lock()
		m.envelope = nil
		m.mu.Unlock()
		if err := s.Send(context.Background(), "jo smith@bücher.example", "someone@mail.example", withHeader("To: someone@mail.example\r\n")); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		m.mu.Lock()
		env := strings.Join(m.envelope, "\n")
		m.mu.Unlock()
		if !strings.Contains(env, `MAIL FROM:<"jo smith"@xn--bcher-kva.example>`) {
			t.Errorf("%s: envelope %q", mode, env)
		}
	}
}
