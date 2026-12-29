package relay

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/textproto"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// An owner who doesn't run the server can't use aliaszero release, so every
// note that offers a kept original can be answered instead.

var releaseAddr = regexp.MustCompile(`reply\+get\.[a-z2-7]{26}@example\.com`)

// kept is a fixture whose owner just got a note about a kept mail, with the
// note, its release address, the kept mail's id and the log.
type kept struct {
	*fixture
	note, addr, id string
	log            *bytes.Buffer
}

func keptMail(t *testing.T, from string) *kept {
	t.Helper()
	k := &kept{fixture: newFixture(t), log: &bytes.Buffer{}}
	k.relay.log = slog.New(slog.NewTextHandler(k.log, nil))
	switch from {
	case "shield":
		k.relay.cfg.Shield, k.relay.cfg.Clean = ShieldOn, inProcess
		k.take(t, withFile("g1", "Hello", "run.bat", "echo as it came"))
	case "dmarc":
		k.relay.cfg.DMARCPolicy = DMARCHold
		if res, err := handleMail(t, k.fixture, dmarcFail+customerMail); err != nil || res != Held {
			t.Fatal(res, err)
		}
	case "room":
		k.relay.cfg.Shield, k.relay.cfg.Clean, k.relay.cfg.ScanRoom = ShieldOn, inProcess, "/nonexistent/scan-room"
		k.take(t, withFile("g1", "See attached", "contract.rtf", odd))
		visits(k.fixture, roomTries)
		if len(k.sender.out) < 2 {
			t.Fatal("no note from the scan room")
		}
	}
	k.note = text(t, []byte(k.last()))
	k.addr = releaseAddr.FindString(k.note)
	l, err := k.relay.store.ListQuarantine(context.Background())
	if err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	k.id = l[0].ID
	return k
}

// answer is the owner's mail to a release address.
func (k *kept) answer(t *testing.T, to, id string) (Result, error) {
	t.Helper()
	return k.relay.Handle(context.Background(), envFrom, to, k.sign(t, k.dated(confirmMail(to, id))))
}

// dated gives a mail the date the relay's clock shows.
func (k *kept) dated(raw string) string {
	return strings.Replace(raw, "Mon, 30 Nov 2026 10:00:00 +0000", k.relay.now().UTC().Format(time.RFC1123Z), 1)
}

func (k *kept) released(t *testing.T) bool {
	t.Helper()
	ids, err := k.relay.store.ReleasedQuarantine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(ids) > 0
}

func TestR6EveryNoteOffersReleaseByReply(t *testing.T) {
	why := map[string]string{"shield": "Taken out run.bat: ", "dmarc": "did not vouch for it", "room": "was taken out"}
	for _, from := range []string{"shield", "dmarc", "room"} {
		t.Run(from, func(t *testing.T) {
			k := keptMail(t, from)
			if k.addr == "" {
				t.Fatalf("no release address in the note:\n%s", k.note)
			}
			if !strings.Contains(k.note, "aliaszero release "+k.id) {
				t.Error("the command is gone from the note")
			}
			if i, j := strings.Index(k.note, why[from]), strings.Index(k.note, k.addr); i < 0 || i > j {
				t.Errorf("the note doesn't say why before it offers the original:\n%s", k.note)
			}
			h := header(t, []byte(k.last())).Header
			if from == "shield" {
				// The note is at the top of the customer's mail, whose Reply
				// goes to the customer, and one tap writes to the address.
				if strings.Contains(h.Get("Reply-To"), "+get.") || !strings.Contains(k.note, `<a href="mailto:`+k.addr+`">`) {
					t.Errorf("Reply-To %q\n%s", h.Get("Reply-To"), k.note)
				}
			} else if !strings.Contains(h.Get("Reply-To"), k.addr) || !strings.Contains(h.Get("From"), k.addr) || h.Get("Auto-Submitted") != "auto-generated" {
				t.Errorf("a reply to the note would not reach the release address: %v", h)
			}
		})
	}
}

func TestR6ReleaseByReplyWorksOnce(t *testing.T) {
	for _, from := range []string{"shield", "dmarc"} {
		k := keptMail(t, from)
		ctx := context.Background()
		n := len(k.sender.out)
		if res, err := k.answer(t, k.addr, "<get1@mail.gmail.example>"); err != nil || res != Replied {
			t.Fatalf("%s: got %v %v", from, res, err)
		}
		// Retried by the owner's provider: the same answer, and nothing twice.
		if res, err := k.answer(t, k.addr, "<get1@mail.gmail.example>"); err != nil || res != Replied {
			t.Fatalf("%s: retry got %v %v", from, res, err)
		}
		if done, err := k.relay.ForwardReleased(ctx); done != 1 || err != nil {
			t.Fatalf("%s: released %d %v", from, done, err)
		}
		if len(k.sender.out) != n+1 {
			t.Fatalf("%s: sent %d", from, len(k.sender.out)-n)
		}
		got := k.sender.out[n]
		if want := map[string]string{"shield": "echo as it came", "dmarc": "ESP32"}[from]; got.rcpt != "owner@gmail.example" || !strings.Contains(string(got.raw), want) {
			t.Fatalf("%s: to %s\n%s", from, got.rcpt, got.raw)
		}
		k.log.Reset()
		if _, err := k.answer(t, k.addr, "<get2@mail.gmail.example>"); !errors.As(err, new(Rejected)) {
			t.Errorf("%s: a second reply got %v", from, err)
		}
		if done, _ := k.relay.ForwardReleased(ctx); done != 0 || len(k.sender.out) != n+1 {
			t.Errorf("%s: a second reply sent something", from)
		}
		if !strings.Contains(k.log.String(), "release refused") {
			t.Errorf("%s: no reason in the log:\n%s", from, k.log)
		}
	}
}

// A second reply while the first is still on its way does nothing either.
func TestR6SecondReleaseReplyBeforeTheOriginalWentOut(t *testing.T) {
	k := keptMail(t, "shield")
	if _, err := k.answer(t, k.addr, "<get1@mail.gmail.example>"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.answer(t, k.addr, "<get2@mail.gmail.example>"); !errors.As(err, new(Rejected)) {
		t.Fatalf("got %v", err)
	}
}

func TestR6ReleaseRefusals(t *testing.T) {
	refused := func(t *testing.T, k *kept, res Result, err error, why string) {
		t.Helper()
		if !errors.As(err, new(Rejected)) {
			t.Errorf("got %v %v, want a refusal", res, err)
		}
		if k.released(t) {
			t.Error("the original was released")
		}
		if !strings.Contains(k.log.String(), why) {
			t.Errorf("the log does not say why (%q):\n%s", why, k.log)
		}
	}
	t.Run("a stranger", func(t *testing.T) {
		k := keptMail(t, "shield")
		raw := strings.Replace(k.dated(confirmMail(k.addr, "<x1@evil.example>")), "owner@gmail.example", "eve@gmail.example", 1)
		res, err := k.relay.Handle(context.Background(), envFrom, k.addr, k.sign(t, raw))
		refused(t, k, res, err, "stranger")
	})
	t.Run("a forged owner", func(t *testing.T) {
		k := keptMail(t, "shield")
		res, err := k.relay.Handle(context.Background(), envFrom, k.addr, []byte(k.dated(confirmMail(k.addr, "<x2@evil.example>"))))
		refused(t, k, res, err, "failed sender check")
	})
	t.Run("another owner mailbox", func(t *testing.T) {
		k := keptMail(t, "shield")
		k.relay.cfg.Owners = append(k.relay.cfg.Owners, "second@gmail.example")
		raw := strings.Replace(k.dated(confirmMail(k.addr, "<x3@mail.gmail.example>")), "owner@gmail.example", "second@gmail.example", 1)
		res, err := k.relay.Handle(context.Background(), envFrom, k.addr, k.sign(t, raw))
		refused(t, k, res, err, "another owner mailbox")
	})
	t.Run("an unknown token", func(t *testing.T) {
		k := keptMail(t, "shield")
		res, err := k.answer(t, "reply+get."+newConfirmToken()+"@example.com", "<x4@mail.gmail.example>")
		refused(t, k, res, err, "unknown or expired")
	})
	t.Run("a confirm-style address", func(t *testing.T) {
		k := keptMail(t, "shield")
		res, err := k.answer(t, strings.Replace(k.addr, "+get.", "+ok.", 1), "<x5@mail.gmail.example>")
		refused(t, k, res, err, "unknown or expired")
		// And a confirm token is no release token.
		p, f := outlook(t)
		start := StartAddress("reply+", "example.com", "dan@dan.example")
		if _, err := f.relay.Handle(context.Background(), envFrom, start, signNoTime(t, f, p.mail(ownerStartMail(start)), p.keys)); err != nil {
			t.Fatal(err)
		}
		get := strings.Replace(confirmAddrIn(t, notes(f, p.owner)[0]), "+ok.", "+get.", 1)
		if _, err := f.relay.Handle(context.Background(), envFrom, get, signNoTime(t, f, p.mail(confirmMail(get, "<x6@mail.example>")), p.keys)); !errors.As(err, new(Rejected)) || toCustomers(f, p.owner) != 0 {
			t.Errorf("a confirm token released something: %v", err)
		}
	})
	t.Run("an expired token", func(t *testing.T) {
		k := keptMail(t, "shield")
		at := time.Now().Add(store.QuarantineKeep + time.Hour)
		k.relay.now = func() time.Time { return at }
		raw := signNoTime(t, k.fixture, k.dated(confirmMail(k.addr, "<x7@mail.gmail.example>")), []string{"From", "To", "Subject", "Date", "Message-ID"})
		res, err := k.relay.Handle(context.Background(), envFrom, k.addr, raw)
		refused(t, k, res, err, "unknown or expired")
	})
	t.Run("the original was dropped", func(t *testing.T) {
		k := keptMail(t, "shield")
		if ok, err := k.relay.store.DropQuarantine(context.Background(), k.id); !ok || err != nil {
			t.Fatal(ok, err)
		}
		res, err := k.answer(t, k.addr, "<x8@mail.gmail.example>")
		refused(t, k, res, err, "unknown or expired")
	})
	t.Run("an out-of-office reply", func(t *testing.T) {
		k := keptMail(t, "dmarc")
		raw := strings.Replace(k.dated(confirmMail(k.addr, "<x9@mail.gmail.example>")), "MIME-Version", "Auto-Submitted: auto-replied\r\nMIME-Version", 1)
		if res, err := k.relay.Handle(context.Background(), envFrom, k.addr, k.sign(t, raw)); err != nil || res != Dropped || k.released(t) {
			t.Errorf("got %v %v", res, err)
		}
	})
}

func TestR6ReleaseRepliesAreRateLimited(t *testing.T) {
	k := keptMail(t, "shield")
	at := time.Now()
	k.relay.now = func() time.Time { return at }
	for i := range releaseDailyLimit {
		_, err := k.answer(t, "reply+get."+newConfirmToken()+"@example.com", "<r"+strings.Repeat("x", i+1)+"@mail.gmail.example>")
		if !errors.As(err, new(Rejected)) {
			t.Fatal(i, err)
		}
	}
	// Temporary, so the owner's provider tries again and nothing is lost.
	if _, err := k.answer(t, k.addr, "<late@mail.gmail.example>"); !errors.Is(err, ErrQuota) || k.released(t) {
		t.Fatalf("over the limit: %v", err)
	}
	at = at.Add(25 * time.Hour)
	if res, err := k.answer(t, k.addr, "<late@mail.gmail.example>"); err != nil || res != Replied {
		t.Fatalf("the day after: %v %v", res, err)
	}
}

// Amazon SES refuses programs. The owner asked by mail, so the answer comes
// by mail too, and the original stays kept.
func TestR6OwnerHearsWhenTheOriginalIsRefused(t *testing.T) {
	k := keptMail(t, "shield")
	s := &refusesFiles{fakeSender: k.sender, name: "run.bat"}
	k.relay.send = s
	if _, err := k.answer(t, k.addr, "<get1@mail.gmail.example>"); err != nil {
		t.Fatal(err)
	}
	n := len(k.sender.out)
	if done, err := k.relay.ForwardReleased(context.Background()); done != 0 || err != nil {
		t.Fatal(done, err)
	}
	if len(k.sender.out) != n+1 {
		t.Fatalf("%d notes, want one", len(k.sender.out)-n)
	}
	note := text(t, []byte(k.last()))
	for _, want := range []string{"jane@customer.example", "does not take the file type", "still kept", "as a link"} {
		if !strings.Contains(strings.ReplaceAll(note, "\n", " "), want) {
			t.Errorf("the note lacks %q:\n%s", want, note)
		}
	}
	if l, _ := k.relay.store.ListQuarantine(context.Background()); len(l) != 1 || l[0].Released {
		t.Errorf("not kept: %+v", l)
	}
	// It is not tried or noted again by itself.
	_, _ = k.relay.ForwardReleased(context.Background())
	if len(k.sender.out) != n+1 {
		t.Error("noted twice")
	}
}

type refusesFiles struct {
	*fakeSender
	name string
}

func (r *refusesFiles) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	if bytes.Contains(raw, []byte(`name="`+r.name)) || bytes.Contains(raw, []byte("name="+r.name)) {
		return &textproto.Error{Code: 554, Msg: "Transaction failed: Illegal filename 'run.bat'."}
	}
	return r.fakeSender.Send(ctx, from, rcpt, raw)
}

// A release address in the owner's quote never reaches the customer.
func TestR6ReleaseAddressStaysOutOfReplies(t *testing.T) {
	for _, policy := range []LeakPolicy{"", LeakOff} {
		k := keptMail(t, "shield")
		k.relay.cfg.LeakPolicy = policy
		token := replyAddr.FindStringSubmatch(header(t, k.sender.out[0].raw).Header.Get("Reply-To"))[1]
		raw := strings.Replace(ownerReply(token), "> Hello", "> write to "+k.addr+" from this mailbox\r\n> Hello", 1)
		if res, err := k.relay.Handle(context.Background(), envFrom, "reply+"+token+"@example.com", k.sign(t, raw)); err != nil || res != Replied {
			t.Fatal(res, err)
		}
		if got := text(t, []byte(k.last())); strings.Contains(got, "+get.") || !strings.Contains(got, "write to support@example.com from") {
			t.Errorf("%q: the customer gets\n%s", policy, got)
		}
	}
}
