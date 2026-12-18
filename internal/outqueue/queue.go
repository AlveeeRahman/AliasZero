// Package outqueue keeps outgoing mail on disk when a delivery fails for a
// reason that may pass (a 4xx answer, a server that can't be reached, a
// server that offers no STARTTLS) and tries it again with growing gaps.
//
// Nothing is ever sent in plain text to get a mail out: a server without
// STARTTLS stays a temporary failure, so the mail waits in the queue.
//
// Mail for a customer is given up after GiveUp (4 days by default, the
// usual mail server practice) and the owners are told. Mail for an owner's
// own mailbox is never dropped by the queue: after GiveUp the owners are told
// once, and it keeps being tried every MaxGap until it goes out or the owner
// removes it with aliaszero queue drop.
package outqueue

import (
	"context"
	"errors"
	"net/textproto"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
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
	Dequeue(ctx context.Context, id string) error
}

// Defaults.
const (
	DefaultGiveUp = 4 * 24 * time.Hour
	FirstGap      = 5 * time.Minute
	MaxGap        = 4 * time.Hour
)

// Queue implements the relay's Sender: it tries Next once, and on a
// temporary failure keeps the mail and reports success, so the mail is not
// lost and the inbound side is not asked to send it again.
type Queue struct {
	Next  Sender
	Store Store
	// GiveUp is how long a customer's mail is tried. Zero means 4 days.
	GiveUp time.Duration
	// Keep reports mail that is never given up: mail for an owner's own
	// mailbox. Nil keeps nothing.
	Keep func(rcpt string) bool
	// Late is told when a mail is given up (final) or, for kept mail, when
	// it passes GiveUp (once). It should tell the owners.
	Late func(ctx context.Context, q store.Queued, final bool, err error)
	// Log, if set, is told what the queue does.
	Log func(msg string, args ...any)

	now func() time.Time
}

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

// Gap is the wait before try n+1, after n tries: 5 minutes, doubling, at
// most 4 hours.
func Gap(n int) time.Duration {
	d := FirstGap
	for i := 1; i < n && d < MaxGap; i++ {
		d *= 2
	}
	return min(d, MaxGap)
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
	err := q.Next.Send(ctx, from, rcpt, raw)
	if err == nil || Permanent(err) {
		return err
	}
	id, qerr := q.Store.Enqueue(context.WithoutCancel(ctx), from, rcpt, raw, redact.Err(err), q.clock().Add(Gap(1)))
	if qerr != nil {
		q.log("could not queue a mail that failed for now, returning the failure", "err", redact.Err(err), "queue_err", qerr)
		return err
	}
	q.log("mail queued for another try", "id", id, "err", redact.Err(err))
	return nil
}

// RunOnce tries every queued mail that is due and returns how many went out.
func (q *Queue) RunOnce(ctx context.Context) (int, error) {
	due, err := q.Store.DueQueued(ctx, q.clock(), 50)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, m := range due {
		if ctx.Err() != nil {
			return sent, ctx.Err()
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
		keep := q.Keep != nil && q.Keep(m.Rcpt)
		old := q.clock().Sub(m.Created) >= q.giveUp()
		switch {
		case !keep && (Permanent(err) || old):
			q.log("queued mail given up", "id", m.ID, "tries", m.Tries+1, "err", redact.Err(err))
			if q.Late != nil {
				q.Late(ctx, m, true, err)
			}
			if derr := q.Store.Dequeue(ctx, m.ID); derr != nil {
				return sent, derr
			}
		case keep && (Permanent(err) || old):
			if !m.Notified && q.Late != nil {
				q.Late(ctx, m, false, err)
			}
			if rerr := q.Store.Requeue(ctx, m.ID, redact.Err(err), q.clock().Add(MaxGap), true); rerr != nil {
				return sent, rerr
			}
		default:
			if rerr := q.Store.Requeue(ctx, m.ID, redact.Err(err), q.clock().Add(Gap(m.Tries+1)), m.Notified); rerr != nil {
				return sent, rerr
			}
		}
	}
	return sent, nil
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
