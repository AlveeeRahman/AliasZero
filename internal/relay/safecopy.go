package relay

import (
	"context"
	"errors"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
)

// SafeCopier keeps a sealed copy of mail the relay had in hand and could
// not deliver (internal/safecopy). *safecopy.Keeper is one.
type SafeCopier interface {
	Save(ctx context.Context, c safecopy.Copy, key string) (string, error)
	Delivered(ctx context.Context, key string)
}

// Events counted for /metrics.
const (
	eventSafeKept    = "safe-kept"
	eventSafeNotKept = "safe-not-kept"
	eventNoteOwner   = "owner-note" // a note through NoteOwner, counted by its kind
)

// sendFailure marks an error that came from sending a mail: a forward, a
// reply or a start. Only those get a safe copy. A refusal the relay made on
// purpose (spam, a blocked sender, DMARC, an unknown recipient) never does,
// so nobody can fill the folder by sending junk that the relay refuses.
type sendFailure struct {
	kind  string // FailedForward, FailedReply or FailedStart
	cause error  // the send's own error
	err   error  // what sendFailed made of it
	// held, when set, is the mail to keep in place of the one the relay was
	// handling: a confirmed start keeps the held mail, not the owner's
	// answer to the confirmation note.
	held *heldCopy
}

// heldCopy is a held mail to keep, with its own key.
type heldCopy struct {
	from, rcpt, key string
	raw             []byte
}

func (e *sendFailure) Error() string { return e.err.Error() }
func (e *sendFailure) Unwrap() error { return e.err }

// safeKey is the key of a mail's safe copy: the relay's key for the mail
// (recipient and Message-ID) with its envelope sender and From address, so
// another mail that reuses the Message-ID can't remove the copy.
func safeKey(key, envFrom string, msg *Message) string {
	from := ""
	if msg != nil {
		v := msg.Header.Get("From")
		if a, err := mail.ParseAddress(v); err == nil {
			from = a.Address
		} else {
			from = strings.TrimSpace(v)
		}
	}
	return key + "\x00" + strings.ToLower(strings.TrimSpace(envFrom)) + "\x00" + strings.ToLower(from)
}

// heldSafeKey is the key of the safe copy of a held start.
func heldSafeKey(rcpt, dedupe string) string { return "held " + strings.ToLower(rcpt) + " " + dedupe }

// policyRefusal reports whether a provider's refusal is for the mail's
// content or the sender's standing: an RFC 3463 code 5.7.x, such as spam
// or a virus. The sender gets the bounce and the owner a note
// (noteRefusedForward), so no copy is kept, and junk mail that the owner's
// provider refuses can't fill the folder.
func policyRefusal(err error) bool {
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code < 500 {
		return false
	}
	f := strings.Fields(te.Msg)
	return len(f) > 0 && enhancedStatus(f[0]) && strings.HasPrefix(f[0], "5.7.")
}

// keepSafe keeps a safe copy of a message whose send failed, as received,
// and removes the copy once a later try of it was forwarded or sent. key is
// the copy's key (safeKey), the same for every retry of the mail. A retry
// that ends any other way (dropped, held) keeps the copy, since nothing says
// the mail arrived.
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
	if sf.kind == FailedForward && reason == safecopy.ReasonRefused && policyRefusal(sf.cause) {
		r.log.Info("no safe copy of a forward refused as spam or by policy: the sender got a bounce and you a note", "reason", failureReason(sf.cause))
		return
	}
	if h := sf.held; h != nil {
		from, rcpt, raw, key = h.from, h.rcpt, h.raw, h.key
	}
	c := safecopy.Copy{
		Kind: sf.kind, Stage: safecopy.StageReceived, Reason: reason, Detail: failureReason(sf.cause),
		EnvFrom: from, Rcpt: rcpt, MaybeSent: maybeDelivered(sf.cause), Raw: raw,
	}
	id, serr := r.cfg.Safe.Save(ctx, c, key)
	if serr != nil {
		r.sent(ctx, eventSafeNotKept)
		r.log.Error("no safe copy kept of a mail that was not delivered", "kind", sf.kind, "err", redact.Err(serr))
		return
	}
	r.sent(ctx, eventSafeKept)
	r.log.Info("safe copy of a mail that was not delivered", "id", id, "kind", sf.kind, "reason", reason)
}

// safeDelivered removes the safe copy kept under key, after a held mail
// went out.
func (r *Relay) safeDelivered(ctx context.Context, key string) {
	if r.cfg.Safe != nil {
		r.cfg.Safe.Delivered(context.WithoutCancel(ctx), key)
	}
}

// NoteOwner sends the owner of the first support address a short note from
// that address, at most once a day for each kind. Other parts of the
// service, such as safe copy, use it. text must not hold an address.
func (r *Relay) NoteOwner(ctx context.Context, kind, subject, text string) {
	as := r.aliases()
	if len(as) == 0 {
		return
	}
	alias := as[0]
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" {
		return
	}
	n, err := r.store.CountEvents(ctx, eventNoteOwner, kind, r.now().Add(-24*time.Hour))
	if err != nil || n > 0 {
		return
	}
	if err := r.store.AddEvent(ctx, eventNoteOwner, kind); err != nil {
		r.log.Error("count owner note", "err", redact.Err(err))
		return
	}
	if err := r.send.Send(ctx, alias.Address, owner, r.plainNote(alias, owner, subject, text)); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send owner note", "kind", kind, "err", redact.Err(err))
	}
}
