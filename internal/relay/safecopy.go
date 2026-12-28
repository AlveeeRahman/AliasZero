package relay

import (
	"context"
	"errors"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
)

// SafeCopier keeps a sealed copy of mail the relay had in hand and could
// not deliver (internal/safecopy). *safecopy.Keeper is one.
type SafeCopier interface {
	Save(ctx context.Context, c safecopy.Copy, key string) (string, error)
	Delivered(ctx context.Context, key string)
}

// sendFailure marks an error that came from sending a mail: a forward, a
// reply or a start. Only those get a safe copy. A refusal the relay made on
// purpose (spam, a blocked sender, DMARC, an unknown recipient) never does,
// so nobody can fill the folder by sending junk.
type sendFailure struct {
	kind  string // FailedForward, FailedReply or FailedStart
	cause error  // the send's own error
	err   error  // what sendFailed made of it
}

func (e *sendFailure) Error() string { return e.err.Error() }
func (e *sendFailure) Unwrap() error { return e.err }

// keepSafe keeps a safe copy of a message whose send failed, as received,
// and removes the copy once a later try of it was forwarded or sent. key is
// the message's key in handle, the same for every retry of it. A retry that
// ends any other way (dropped, held) keeps the copy, since nothing says the
// mail arrived.
func (r *Relay) keepSafe(ctx context.Context, from, rcpt string, raw []byte, key string, res Result, err error) {
	if r.cfg.Safe == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	if err == nil {
		if res == Forwarded || res == Replied {
			r.cfg.Safe.Delivered(ctx, key)
		}
		return
	}
	var sf *sendFailure
	if !errors.As(err, &sf) {
		return
	}
	reason := safecopy.ReasonWaiting
	if errors.As(err, new(Rejected)) {
		reason = safecopy.ReasonRefused
	}
	c := safecopy.Copy{
		Kind: sf.kind, Stage: safecopy.StageReceived, Reason: reason, Detail: failureReason(sf.cause),
		EnvFrom: from, Rcpt: rcpt, MaybeSent: maybeDelivered(sf.cause), Raw: raw,
	}
	id, serr := r.cfg.Safe.Save(ctx, c, key)
	if serr != nil {
		r.log.Error("no safe copy kept of a mail that was not delivered", "kind", sf.kind, "err", redact.Err(serr))
		return
	}
	r.log.Info("safe copy of a mail that was not delivered", "id", id, "kind", sf.kind, "reason", reason)
}
