package relay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
	"github.com/AlveeeRahman/AliasZero/internal/store"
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
// (recipient and Message-ID) with its envelope sender, From address and a
// hash of its body. Another mail that reuses the Message-ID, sender and
// From, which anyone can write, is a different mail to the relay's
// duplicate check and is forwarded, so it must not remove the copy. A retry
// of the same mail has the same body, and so the same key.
func safeKey(key, envFrom string, msg *Message) string {
	from, body := "", ""
	if msg != nil {
		v := msg.Header.Get("From")
		if a, err := mail.ParseAddress(v); err == nil {
			from = a.Address
		} else {
			from = strings.TrimSpace(v)
		}
		sum := sha256.Sum256(msg.Body)
		body = hex.EncodeToString(sum[:16])
	}
	return key + "\x00" + asciiLower(strings.TrimSpace(envFrom)) + "\x00" + asciiLower(from) + "\x00" + body
}

// heldSafeKey is the key of the safe copy of a held start.
func heldSafeKey(rcpt, dedupe string) string { return "held " + strings.ToLower(rcpt) + " " + dedupe }

// keepSafe keeps a safe copy of a message whose send failed, as received,
// and removes the copy once a later try of it was forwarded or sent. key is
// the copy's key (safeKey), the same for every retry of the mail. A retry
// that ends any other way (dropped, held) keeps the copy, since nothing says
// the mail arrived.
func (r *Relay) keepSafe(ctx context.Context, from, rcpt string, msg *Message, raw []byte, key string, res Result, err error) {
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
	if h := sf.held; h != nil {
		from, rcpt, raw, key = h.from, h.rcpt, h.raw, h.key
	}
	c := safecopy.Copy{
		Kind: sf.kind, Stage: safecopy.StageReceived, Reason: reason, Detail: failureReason(sf.cause),
		EnvFrom: from, Rcpt: rcpt, MaybeSent: maybeDelivered(sf.cause), Raw: raw,
	}
	if sf.kind == FailedForward && sf.held == nil {
		c.Proven = provenSender(msg, from)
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

// provenSender is a customer's mail's sender as far as the receiving edge
// proved it, for the share of the safe copy folder its copy counts toward.
// This is the proof the daily and hourly limits go by (senderKey,
// fromProven): the From address when DMARC passed for its domain or a DKIM
// signature aligned with it passed (RFC 7489 section 3.1), else the
// envelope sender when SPF passed for its domain (RFC 7208 section 2.6.1).
// Domain is the registrable domain, and "" when nothing proved one.
func provenSender(msg *Message, envFrom string) store.SafeShare {
	if msg == nil {
		return store.SafeShare{}
	}
	if fromProven(msg) {
		if a, err := mail.ParseAddress(msg.Header.Get("From")); err == nil {
			if d := asciiDomain(domainOf(a.Address)); d != "" {
				return store.SafeShare{Addr: a.Address, Domain: registrable(d)}
			}
		}
	}
	env := strings.Trim(strings.TrimSpace(envFrom), "<>")
	if d := asciiDomain(domainOf(env)); d != "" && strings.Contains(env, "@") {
		if spf, checked := edgeResult(msg, "spf", "smtp.mailfrom"); spf == "pass" && asciiDomain(domainOf(checked)) == d {
			return store.SafeShare{Addr: env, Domain: registrable(d)}
		}
	}
	return store.SafeShare{}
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
// service, such as safe copy, use it. text must not hold an address. The
// note goes out in the background, so the caller, which may be handling a
// mail, does not wait for it.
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
	ctx = context.WithoutCancel(ctx)
	// ownerMu keeps the daily count to one note per kind, and the note is
	// counted in r.notes in the same step, so WaitNotes can't come between
	// the count and the send.
	r.ownerMu.Lock()
	if r.notesShut {
		r.ownerMu.Unlock()
		return
	}
	n, err := r.store.CountEvents(ctx, eventNoteOwner, kind, r.now().Add(-24*time.Hour))
	if err == nil && n == 0 {
		err = r.store.AddEvent(ctx, eventNoteOwner, kind)
		if err != nil {
			r.log.Error("count owner note", "err", redact.Err(err))
		}
	}
	if err != nil || n > 0 {
		r.ownerMu.Unlock()
		return
	}
	r.notes.Add(1)
	r.ownerMu.Unlock()
	go func() {
		defer r.notes.Done()
		nctx, cancel := context.WithTimeout(ctx, noteTime)
		defer cancel()
		if err := r.send.Send(nctx, alias.Address, owner, r.plainNote(alias, owner, subject, text)); err != nil {
			r.failed(nctx, FailedNote, owner, err)
			r.log.Error("send owner note", "kind", kind, "err", redact.Err(err))
		}
	}()
}
