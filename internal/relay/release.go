package relay

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// ReleaseMarker begins the part of a release address after the reply
// prefix. A note that offers a kept original names
//
//	reply+get.<token>@example.com
//
// and a mail from the owner to it does what aliaszero release does. Like
// ConfirmMarker it ends in a dot, which no reply token contains.
const ReleaseMarker = "get."

const (
	eventReleaseReply = "release-reply" // an owner's mail to a release address, keyed by owner

	// releaseDailyLimit caps the mails to release addresses in 24 hours for
	// each owner mailbox. Each one can cause a forward or a note.
	releaseDailyLimit = 20
)

type askedKey struct{}

// askedByMail reports whether ctx carries a kept mail its owner asked for by
// mail.
func askedByMail(ctx context.Context) bool {
	v, _ := ctx.Value(askedKey{}).(bool)
	return v
}

// releaseAddress makes an address that releases the held mail id once, for
// owner alone, or "" when it can't. The note then names only the command.
func (r *Relay) releaseAddress(ctx context.Context, id, owner string, alias *mail.Address) string {
	if owner == "" || r.cfg.ReplyPrefix == "" {
		return ""
	}
	token := newConfirmToken()
	if err := r.store.AddRelease(ctx, token, id, owner); err != nil {
		r.log.Error("no release address made for a kept mail", "id", id, "err", redact.Err(err))
		return ""
	}
	return r.replyAddress(ReleaseMarker+token, alias.Address)
}

// ownerRelease releases a held mail when the owner writes to the release
// address in the note about it. The mail must pass the same owner checks as
// a reply and come from the mailbox the note went to. An address works once
// and only while the held mail is kept.
func (r *Relay) ownerRelease(ctx context.Context, rcpt, token string, msg *Message, raw []byte) (Result, error) {
	if _, err := r.checkOwnerMail(ctx, msg, raw, rcpt, "release", r.allOwners()); errors.Is(err, errAutomatic) {
		return Dropped, nil
	} else if err != nil {
		return "", err
	}
	refuse := func(why string) (Result, error) {
		r.log.Warn("release refused", "why", why)
		return "", Rejected{why}
	}
	from, _ := mail.ParseAddress(msg.Header.Get("From")) // checked by checkOwnerMail
	key := r.store.Index(eventReleaseReply, asciiLower(from.Address))
	n, err := r.store.CountEvents(ctx, eventReleaseReply, key, r.now().Add(-24*time.Hour))
	if err != nil {
		return "", err
	}
	if n >= releaseDailyLimit {
		// Temporary: the owner's provider keeps the mail and tries again.
		r.log.Warn("daily limit of release mails reached", "limit", releaseDailyLimit)
		return "", fmt.Errorf("release mails: %w", ErrQuota)
	}
	if err := r.store.AddEvent(ctx, eventReleaseReply, key); err != nil {
		return "", err
	}
	const gone = "unknown or expired release address, or the original is not kept any more"
	rel, err := r.store.Release(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		return refuse(gone)
	}
	if err != nil {
		return "", err
	}
	if !sameAddr(from.Address, rel.Owner) {
		r.log.Warn("release refused", "why", "it came from another owner mailbox")
		return "", Rejected{"only the mailbox that got the note can ask for the original"}
	}
	replyID := firstID(msg.Header.Get("Message-Id"))
	if replyID == "" {
		replyID = rawKey(raw)
	}
	if rel.Used {
		if rel.ReplyKey == r.store.ConfirmKey(replyID) {
			r.log.Info("duplicate release mail ignored")
			return Replied, nil
		}
		return refuse("this release address was already used")
	}
	h, err := r.store.Quarantined(ctx, rel.ID)
	if errors.Is(err, store.ErrNotFound) {
		return refuse(gone)
	}
	if err != nil {
		return "", err
	}
	if !r.now().Before(h.At.Add(store.QuarantineKeep)) {
		return refuse(gone)
	}
	if ok, err := r.store.UseRelease(ctx, token, replyID); err != nil {
		return "", err
	} else if !ok {
		return refuse("this release address was already used")
	}
	// ForwardReleased sends it within a minute.
	r.log.Info("kept mail released by its owner's mail", "id", rel.ID)
	return Replied, nil
}

// noteNotReleased tells an owner who asked for a kept mail by mail that it
// could not be sent, for example because Amazon SES does not take the file
// type of an attachment.
func (r *Relay) noteNotReleased(ctx context.Context, h store.Held, owner, reason string) {
	// Marked first, so a failing send can't turn into a note every minute.
	if err := r.store.ReleaseAnswered(ctx, h.ID); err != nil {
		r.log.Error("release not marked as answered", "id", h.ID, "err", redact.Err(err))
		return
	}
	alias := r.aliasByAddress(h.Alias)
	text := "You asked for the original of the mail from " + h.Sender + " to " + alias.Address + ". It could not be sent to you.\n\n" +
		"The reason: " + reason + ".\n\n" +
		"The original is still kept until " + h.At.Add(store.QuarantineKeep).UTC().Format("2 January 2006") + ". " +
		"If the reason is about a file, ask the sender to send it as a link or as another file type.\n"
	if err := r.send.Send(ctx, alias.Address, owner, r.plainNote(alias, owner, "The original could not be sent", text)); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send release note", "err", redact.Err(err))
	}
}
