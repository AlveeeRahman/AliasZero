// Package outqueue keeps outgoing mail on disk when a delivery fails for a
// reason that may pass (a 4xx answer, a server that can't be reached, a
// server that offers no STARTTLS) and tries it again with growing gaps.
//
// Nothing is ever sent in plain text to get a mail out: a server without
// STARTTLS stays a temporary failure, so the mail waits in the queue.
//
// The gaps, the longest gap and the give-up time are settings, as RFC 5321
// section 4.5.4.1 asks. Mail for a customer is given up after the give-up
// time and the owners are told. Mail for an owner's own mailbox is never
// dropped by the queue: after the give-up time the owners are told once and
// it keeps being tried at the longest gap. A permanent refusal of an owner's
// mail stops the tries but keeps the copy, so the owner can fix the cause
// and send it again with aliaszero queue retry, or remove it with
// aliaszero queue drop.
package outqueue

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// Sender delivers one mail. internal/directsend implements it.
type Sender interface {
	Send(ctx context.Context, from, rcpt string, raw []byte) error
}

// Store is where queued mail is kept. *store.Store implements it.
type Store interface {
	Enqueue(ctx context.Context, from, rcpt string, raw []byte, lastErr string, next time.Time) (string, error)
	DueQueued(ctx context.Context, t time.Time, limit int) ([]store.Queued, error)
	Requeue(ctx context.Context, id, lastErr string, next time.Time, notified bool) error
	Postpone(ctx context.Context, id string, next time.Time, notified bool) error
	Dequeue(ctx context.Context, id string) error
}

// Defaults: the first retry soon, the second after half an hour, then the
// gap doubles up to MaxGap, as RFC 5321 section 4.5.4.1 suggests (at least
// 30 minutes between tries once the first quick retry failed, and 4 to 5
// days before giving up).
const (
	DefaultGiveUp = 4 * 24 * time.Hour
	FirstGap      = 5 * time.Minute
	SecondGap     = 30 * time.Minute
	MaxGap        = 4 * time.Hour
)

// Stopped is the next-try time of a kept mail whose tries were stopped by a
// permanent refusal. aliaszero queue retry sets it back to now.
var Stopped = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// Notice says what Late is told about.
type Notice int

const (
	// Delayed: a kept mail passed the give-up time and is still tried.
	Delayed Notice = iota
	// Failed: a customer's mail was given up and removed.
	Failed
	// StoppedKept: an owner's mail was refused for good. The tries stop
	// and the copy stays in the queue.
	StoppedKept
)

// Queue implements the relay's Sender: it tries Next once, and on a
// temporary failure keeps the mail and reports success, so the mail is not
// lost and the inbound side is not asked to send it again.
type Queue struct {
	Next  Sender
	Store Store
	// GiveUp is how long a customer's mail is tried. Zero means
	// DefaultGiveUp.
	GiveUp time.Duration
	// First and Max are the first gap and the longest gap between tries.
	// Zero means FirstGap and MaxGap.
	First, Max time.Duration
	// Keep reports mail that is never given up: mail for an owner's own
	// mailbox. Nil keeps nothing.
	Keep func(rcpt string) bool
	// Late is told once when a customer's mail is given up, when a kept
	// mail passes GiveUp and when a kept mail is refused for good. It
	// should tell the owners. RunOnce serves several domains at once, so
	// Keep and Late may be called from more than one goroutine.
	Late func(ctx context.Context, q store.Queued, n Notice, err error)
	// GaveUp, if set, is told about a customer's mail just before the
	// queue removes it, given up or refused for good, so a safe copy of it
	// can be kept (internal/safecopy).
	GaveUp func(ctx context.Context, q store.Queued, err error)
	// Log, if set, is told what the queue does.
	Log func(msg string, args ...any)
	// FirstTry bounds the try that Send makes before it queues the mail, so
	// a slow or silent server can't hold the inbound request. Zero means
	// DefaultFirstTry. The wait for the answer after the end of the data is
	// never cut short (RFC 5321 section 4.5.3.2.6).
	FirstTry time.Duration
	// Workers is how many destination domains RunOnce serves at once. Zero
	// means DefaultWorkers.
	Workers int

	now func() time.Time
}

// DefaultFirstTry and DefaultWorkers are the defaults of Queue.FirstTry and
// Queue.Workers.
const (
	DefaultFirstTry = 90 * time.Second
	DefaultWorkers  = 4
)

func (q *Queue) clock() time.Time {
	if q.now != nil {
		return q.now()
	}
	return time.Now()
}

func (q *Queue) giveUp() time.Duration {
	if q.GiveUp > 0 {
		return q.GiveUp
	}
	return DefaultGiveUp
}

func (q *Queue) log(msg string, args ...any) {
	if q.Log != nil {
		q.Log(msg, args...)
	}
}

// Gap is the wait before try n+1, after n tries, with the default timing.
func Gap(n int) time.Duration { return gap(n, FirstGap, MaxGap) }

// gap is first after the first try, then the larger of first and
// SecondGap, then doubling, never more than max.
func gap(n int, first, max time.Duration) time.Duration {
	if n <= 1 {
		return min(first, max)
	}
	d := first
	if d < SecondGap {
		d = SecondGap
	}
	for i := 2; i < n && d < max; i++ {
		d *= 2
	}
	return min(d, max)
}

func (q *Queue) gap(n int) time.Duration {
	first, max := q.First, q.Max
	if first <= 0 {
		first = FirstGap
	}
	if max <= 0 {
		max = MaxGap
	}
	return gap(n, first, max)
}

func (q *Queue) maxGap() time.Duration { return q.gap(1 << 20) }

// retryGap is the wait before try n+1 after err. A send that may already
// have arrived (the server got the whole message, then its answer was
// lost) waits at least SecondGap, the 30 minutes of RFC 5321 section
// 4.5.4.1, rather than the short first gap, so a slow server is not sent
// the same message again within minutes.
func (q *Queue) retryGap(n int, err error) time.Duration {
	d := q.gap(n)
	var md interface{ MaybeDelivered() bool }
	if errors.As(err, &md) && md.MaybeDelivered() && d < SecondGap {
		d = min(SecondGap, q.maxGap())
	}
	return d
}

// Permanent reports a refusal that another try would not change: a 5xx
// SMTP answer.
func Permanent(err error) bool {
	var sf interface{ SendingServiceFault() bool }
	if errors.As(err, &sf) && sf.SendingServiceFault() {
		return false
	}
	var te *textproto.Error
	return errors.As(err, &te) && te.Code >= 500
}

// Send tries once and queues the mail on a temporary failure. A permanent
// refusal comes back as it is, so the relay can bounce it as before. If the
// mail can't be queued, the delivery error comes back too, so the inbound
// side tries again and nothing is lost.
func (q *Queue) Send(ctx context.Context, from, rcpt string, raw []byte) error {
	first := q.FirstTry
	if first <= 0 {
		first = DefaultFirstTry
	}
	tctx, cancel := context.WithTimeout(ctx, first)
	err := q.Next.Send(tctx, from, rcpt, raw)
	cancel()
	if err == nil || Permanent(err) {
		return err
	}
	id, qerr := q.Store.Enqueue(context.WithoutCancel(ctx), from, rcpt, raw, redact.Err(err), q.clock().Add(q.retryGap(1, err)))
	if qerr != nil {
		q.log("could not queue a mail that failed for now, returning the failure", "err", redact.Err(err), "queue_err", qerr)
		return err
	}
	q.log("mail queued for another try", "id", id, "err", redact.Err(err))
	return nil
}

// RunOnce tries every queued mail that is due and returns how many went out.
// Mail is grouped by the recipient's domain. A few domains are served at
// once, so one slow destination can't hold up the rest, and within a domain
// the mails go one after another. When a domain's servers don't answer, its
// other mails wait for their next try without another connection, as
// Postfix does for a dead destination.
func (q *Queue) RunOnce(ctx context.Context) (int, error) {
	due, err := q.Store.DueQueued(ctx, q.clock(), 50)
	if err != nil {
		return 0, err
	}
	groups := map[string][]store.Queued{}
	var order []string
	for _, m := range due {
		d := strings.ToLower(m.Rcpt[strings.LastIndexByte(m.Rcpt, '@')+1:])
		if _, ok := groups[d]; !ok {
			order = append(order, d)
		}
		groups[d] = append(groups[d], m)
	}
	workers := q.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	var (
		mu    sync.Mutex
		sent  int
		first error
		wg    sync.WaitGroup
	)
	sem := make(chan struct{}, workers)
	for _, d := range order {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(d string, ms []store.Queued) {
			defer wg.Done()
			defer func() { <-sem }()
			n, err := q.runDomain(ctx, d, ms)
			mu.Lock()
			sent += n
			if err != nil && first == nil {
				first = err
			}
			mu.Unlock()
		}(d, groups[d])
	}
	wg.Wait()
	if first == nil {
		first = ctx.Err()
	}
	return sent, first
}

// runDomain tries the due mails for one domain in turn.
func (q *Queue) runDomain(ctx context.Context, domain string, ms []store.Queued) (int, error) {
	sent := 0
	var downUntil time.Time
	var downErr error
	for _, m := range ms {
		if ctx.Err() != nil {
			return sent, ctx.Err()
		}
		if !downUntil.IsZero() {
			if q.due(m) {
				// Past its give-up age, the mail is settled the same way
				// as if it had been tried (bounced, or the owner told it
				// is late), as Postfix does with maximal_queue_lifetime
				// for mail it defers without a try.
				if serr := q.settle(ctx, m, downErr, false); serr != nil {
					return sent, serr
				}
				continue
			}
			// Not tried, so no try is counted: the mail waits as long as
			// the one that was tried.
			q.log("queued mail not tried, its destination did not answer", "id", m.ID, "domain", domain)
			if perr := q.Store.Postpone(ctx, m.ID, downUntil, m.Notified); perr != nil {
				return sent, perr
			}
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		err := q.Next.Send(sctx, m.From, m.Rcpt, m.Raw)
		cancel()
		if err == nil {
			sent++
			q.log("queued mail delivered", "id", m.ID, "tries", m.Tries+1)
			if derr := q.Store.Dequeue(ctx, m.ID); derr != nil {
				return sent, derr
			}
			continue
		}
		if serr := q.settle(ctx, m, err, true); serr != nil {
			return sent, serr
		}
		if Unreachable(err) {
			downUntil = q.clock().Add(q.retryGap(m.Tries+1, err))
			downErr = fmt.Errorf("not tried, %s did not answer: %w", domain, err)
		}
	}
	return sent, nil
}

// Unreachable reports whether err says the destination could not be
// reached at all (no answer, a network or DNS failure, a timeout, or no
// TLS), which is true for every mail to it, as opposed to an answer about
// one mail or a problem with the mail itself.
func Unreachable(err error) bool {
	var te *textproto.Error
	if errors.As(err, &te) {
		// A 421 before any mail was offered (greeting, EHLO, MAIL FROM)
		// says the service is not available (RFC 5321 section 3.8), which
		// is about the server, not this mail. Postfix throttles the site
		// for it (smtp_site_fail).
		var se smtpout.SetupError
		return te.Code == 421 && errors.As(err, &se)
	}
	var md interface{ MaybeDelivered() bool }
	if errors.As(err, &md) && md.MaybeDelivered() {
		return false
	}
	var ne net.Error
	var tlsErr smtpout.TLSError
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, smtpout.ErrNoSTARTTLS) || errors.As(err, &tlsErr)
}

// due reports whether m, if it were tried now and failed, would be settled
// for its age: a customer's mail past GiveUp, or an owner's mail past
// GiveUp whose owner has not yet been told it is late.
func (q *Queue) due(m store.Queued) bool {
	if q.clock().Sub(m.Created) < q.giveUp() {
		return false
	}
	keep := q.Keep != nil && q.Keep(m.Rcpt)
	return !keep || !m.Notified
}

// settle records a failed try of m: given up, stopped and kept, or due again.
// tried is false for a mail settled for its age without a try of its own,
// so no try is counted for it.
func (q *Queue) settle(ctx context.Context, m store.Queued, err error, tried bool) error {
	if !tried {
		// The notice and the log count the try they report on as m.Tries+1,
		// and this mail had none.
		m.Tries--
	}
	keep := q.Keep != nil && q.Keep(m.Rcpt)
	old := q.clock().Sub(m.Created) >= q.giveUp()
	switch {
	case !keep && (Permanent(err) || old):
		q.log("queued mail given up", "id", m.ID, "tries", m.Tries+1, "err", redact.Err(err))
		if q.GaveUp != nil {
			q.GaveUp(ctx, m, err)
		}
		if q.Late != nil {
			q.Late(ctx, m, Failed, err)
		}
		return q.Store.Dequeue(ctx, m.ID)
	case keep && Permanent(err):
		// Another try would get the same answer, and retrying a 5xx
		// forever only repeats the refusal. The copy stays so the owner
		// can fix the cause and send it again.
		q.log("queued owner mail refused for good, tries stopped, copy kept", "id", m.ID, "tries", m.Tries+1, "err", redact.Err(err))
		if q.Late != nil {
			q.Late(ctx, m, StoppedKept, err)
		}
		return q.Store.Requeue(ctx, m.ID, redact.Err(err), Stopped, true)
	case keep && old:
		if !m.Notified && q.Late != nil {
			q.Late(ctx, m, Delayed, err)
		}
		if !tried {
			return q.Store.Postpone(ctx, m.ID, q.clock().Add(q.maxGap()), true)
		}
		return q.Store.Requeue(ctx, m.ID, redact.Err(err), q.clock().Add(q.maxGap()), true)
	default:
		return q.Store.Requeue(ctx, m.ID, redact.Err(err), q.clock().Add(q.retryGap(m.Tries+1, err)), m.Notified)
	}
}

// Run calls RunOnce every minute until ctx ends.
func (q *Queue) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := q.RunOnce(ctx); err != nil && ctx.Err() == nil {
			q.log("mail queue", "err", err)
		}
	}
}
