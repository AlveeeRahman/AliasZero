package relay

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// DMARCPolicy says what happens to customer mail whose From domain failed
// DMARC (RFC 9989), as read from Cloudflare's Authentication-Results header.
// Only a plain fail counts. none, temperror and permerror are labelled,
// because a broken or missing record says nothing about the mail.
type DMARCPolicy string

const (
	// DMARCLabel forwards the mail with "Unverified:" in the sender's name.
	// It is the default, also for "".
	DMARCLabel DMARCPolicy = "label"
	// DMARCHold keeps the mail back and sends the owner a short note. The
	// owner releases it with a reply or with aliaszero release, or drops it.
	DMARCHold DMARCPolicy = "hold"
	// DMARCRefuse refuses the mail.
	DMARCRefuse DMARCPolicy = "reject"
)

// Held is the Result for mail the DMARC policy kept back.
const Held Result = "held"

const (
	eventDMARCHeld    = "dmarc-held"
	eventDMARCRefused = "dmarc-refused"
	eventDMARCNote    = "dmarc-note"
	// dmarcNoteDailyLimit caps the notes about held mail, so a flood of
	// forged mail can't flood the owner's inbox.
	dmarcNoteDailyLimit = 20
)

type releasedKey struct{}

// released reports whether ctx carries a mail the owner released, which
// skips the DMARC policy.
func released(ctx context.Context) bool {
	v, _ := ctx.Value(releasedKey{}).(bool)
	return v
}

// dmarcPolicy applies the DMARC policy. It returns "" when the mail goes on
// as usual. A pass that names a domain other than the From domain is no pass
// for this From (RFC 7489 section 11.2, RFC 9989 section 4.4), so it is
// treated as a fail. A pass that names no domain is only labelled, since it
// proves nothing either way.
func (r *Relay) dmarcPolicy(ctx context.Context, alias *mail.Address, envFrom string, from *mail.Address, msg *Message, raw []byte, dedupe string) (Result, error) {
	p := r.cfg.DMARCPolicy
	if p == "" || p == DMARCLabel || released(ctx) || (dmarcResult(msg) != "fail" && !dmarcPassedElsewhere(msg)) {
		return "", nil
	}
	if p == DMARCRefuse {
		r.log.Warn("mail refused, DMARC failed", "from", redact.Email(from.Address), "alias", alias.Address)
		r.sent(ctx, eventDMARCRefused)
		return "", Rejected{"the sender's domain did not pass DMARC"}
	}
	id, added, err := r.store.Quarantine(ctx, dedupe, store.Held{
		Alias: alias.Address, EnvFrom: envFrom, Sender: from.Address, Raw: raw, Reason: "dmarc",
	})
	if err != nil {
		if errors.Is(err, store.ErrQuarantineFull) {
			r.log.Warn("quarantine full, sender asked to try again later", "alias", alias.Address)
			return "", ErrBusy
		}
		return "", err
	}
	if !added {
		r.log.Info("held mail delivered again, ignored", "alias", alias.Address)
		return Dropped, nil
	}
	r.log.Warn("mail held, DMARC failed", "id", id, "from", redact.Email(from.Address), "alias", alias.Address)
	r.sent(ctx, eventDMARCHeld)
	r.noteHeld(ctx, alias, from.Address, id)
	return Held, nil
}

// noteHeld tells the owner a mail was held. A failed note is only logged:
// the mail is kept either way, and aliaszero held lists it.
func (r *Relay) noteHeld(ctx context.Context, alias *mail.Address, sender, id string) {
	n, err := r.store.CountEvents(ctx, eventDMARCNote, "", r.now().Add(-24*time.Hour))
	if err != nil {
		r.log.Error("count held-mail notes", "err", redact.Err(err))
		return
	}
	if n >= dmarcNoteDailyLimit {
		r.log.Warn("daily limit of held-mail notes reached", "limit", dmarcNoteDailyLimit)
		return
	}
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" {
		return
	}
	if err := r.send.Send(ctx, alias.Address, owner, r.heldNote(alias, owner, sender, id, r.releaseAddress(ctx, id, owner, alias))); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send held-mail note", "err", redact.Err(err))
		return
	}
	r.sent(ctx, eventDMARCNote)
}

func (r *Relay) heldNote(alias *mail.Address, owner, sender, id, get string) []byte {
	var b strings.Builder
	b.WriteString("AliasZero held a mail sent to " + alias.Address + " that claims to be from " + sender + ".\n\n")
	b.WriteString("The sender's domain did not vouch for it (DMARC failed), so it may be forged. " +
		"It was not forwarded, and nothing was sent back to the sender.\n\n")
	from := &mail.Address{Name: aliasName(alias), Address: alias.Address}
	var replyTo *mail.Address
	if get != "" {
		b.WriteString("To get it anyway, reply to this mail. What you write in the reply is not sent to anyone. " +
			"The reply goes to " + get + ".\n\n")
		from = &mail.Address{Name: aliasName(alias), Address: get}
		replyTo = from
	}
	b.WriteString("The relay's administrator can also look at held mail and decide:\n\n" +
		"    aliaszero held\n" +
		"    aliaszero release " + id + "\n" +
		"    aliaszero drop " + id + "\n\n")
	b.WriteString("A released mail is forwarded with \"Unverified:\" in the sender's name. " +
		"Held mail is deleted after 30 days.\n")

	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	_, _ = qp.Write([]byte(strings.ReplaceAll(b.String(), "\n", "\r\n")))
	_ = qp.Close()

	out := Outgoing{
		From:      from,
		ReplyTo:   replyTo,
		To:        &mail.Address{Address: owner},
		Subject:   mime.QEncoding.Encode("utf-8", "Held a mail that failed DMARC"),
		Date:      r.now(),
		MessageID: NewMessageID(r.cfg.Domain),
		Extra:     [][2]string{{"Auto-Submitted", "auto-generated"}},
	}
	head := textproto.MIMEHeader{}
	head.Set("Mime-Version", "1.0")
	head.Set("Content-Type", "text/plain; charset=utf-8")
	head.Set("Content-Transfer-Encoding", "quoted-printable")
	return out.Build(&Message{Header: head, Body: body.Bytes()})
}

// ForwardReleased forwards the held mail the owner released, through the
// normal path without the DMARC policy. A mail that goes through leaves the
// quarantine. One that is refused for good is held again, because its sender
// was told nothing. A busy relay or an outage keeps it for the next pass. It
// returns how many left the quarantine.
func (r *Relay) ForwardReleased(ctx context.Context) (int, error) {
	r.refresh(ctx)
	ids, err := r.store.ReleasedQuarantine(ctx)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, id := range ids {
		h, err := r.store.Quarantined(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return done, err
		}
		// Someone who asked by mail hears by mail when it can't be sent.
		asked, err := r.store.ReleaseAsked(ctx, id)
		if err != nil {
			return done, err
		}
		fctx := ctx
		if asked != "" {
			fctx = context.WithValue(ctx, askedKey{}, true)
		}
		res, err := r.forwardHeld(fctx, h)
		var rej Rejected
		switch {
		case err == nil:
			r.log.Info("released mail handled", "id", id, "result", string(res))
		case errors.As(err, &rej):
			r.log.Warn("released mail refused, holding it again", "id", id, "reason", rej.Reason)
			if err := r.store.HoldAgain(ctx, id); err != nil {
				return done, err
			}
			if asked != "" {
				r.noteNotReleased(ctx, h, asked, rej.Reason)
			}
			continue
		default:
			r.log.Warn("released mail kept for the next try", "id", id, "err", redact.Err(err))
			continue
		}
		if _, err := r.store.DropQuarantine(ctx, id); err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}

func (r *Relay) forwardHeld(ctx context.Context, h store.Held) (Result, error) {
	msg, err := Parse(h.Raw)
	if err != nil {
		return "", Rejected{"malformed message"}
	}
	key := firstID(msg.Header.Get("Message-Id"))
	if key == "" {
		key = rawKey(h.Raw)
	}
	key = strings.ToLower(h.Alias) + " " + key
	if !r.begin(key) {
		return "", ErrInFlight
	}
	defer r.end(key)
	ctx = context.WithValue(ctx, releasedKey{}, true)
	if h.Reason == reasonShield {
		ctx = context.WithValue(ctx, originalKey{}, true)
	}
	return r.customerMail(ctx, r.aliasByAddress(h.Alias), h.EnvFrom, msg, h.Raw)
}

// dmarcPassedElsewhere reports a DMARC pass whose header.from names a domain
// other than the From domain.
func dmarcPassedElsewhere(msg *Message) bool {
	v, checked := edgeResult(msg, "dmarc", "header.from")
	return v == "pass" && checked != "" && !dmarcPassed(msg)
}
