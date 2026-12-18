package relay

import (
	"context"
	"errors"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// MaybeSentHold is how long a message whose send may already have arrived
// is kept from being sent again. The sending service got the whole message
// and then its answer to the final dot was lost, so the mail may well be on
// its way (RFC 5321 section 4.5.3.2.6). The Worker and the sending server
// retry within minutes, and resending at once is how one reply reaches the
// customer twice. 30 minutes is the shortest retry gap RFC 5321 section
// 4.5.4.1 asks for, and the same wait the delivery queue uses after such a
// send (outqueue.SecondGap). After it a retry is sent again: RFC 5321 and
// RFC 1047 leave a possible duplicate as the price of never losing mail.
const MaybeSentHold = 30 * time.Minute

// maybeDelivered reports whether err says the message may have arrived,
// as smtpout.AfterDataError does.
func maybeDelivered(err error) bool {
	var md interface{ MaybeDelivered() bool }
	return errors.As(err, &md) && md.MaybeDelivered()
}

func (r *Relay) maybeKey(kind, key string) string {
	return r.store.Index("maybe-sent", kind+" "+key)
}

// heldAfterMaybe reports whether a send of this message may have arrived
// less than MaybeSentHold ago. An older mark is removed so the retry goes
// out.
func (r *Relay) heldAfterMaybe(ctx context.Context, kind, key string) (bool, error) {
	mk := r.maybeKey(kind, key)
	at, err := r.store.MarkedAt(ctx, mk)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if r.now().Sub(at) < MaybeSentHold {
		return true, nil
	}
	return false, r.store.Forget(ctx, mk)
}

// markMaybeSent records that a send failed in a way that may have
// delivered the message, when err says so.
func (r *Relay) markMaybeSent(ctx context.Context, kind, key string, err error) {
	if !maybeDelivered(err) {
		return
	}
	if merr := r.store.MarkAt(ctx, r.maybeKey(kind, key), r.now()); merr != nil {
		r.log.Error("maybe-delivered send not recorded", "err", redact.Err(merr))
	}
}
