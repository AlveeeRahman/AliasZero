package relay

import (
	"bytes"
	"context"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
)

// eventLimitNote counts the notes that tell an owner the daily sending
// limit was reached. Its key is the kind of send that hit the limit.
const eventLimitNote = "limit-note"

// eventServiceNote counts the notes that tell an owner the sending service
// refused the relay.
const eventServiceNote = "service-note"

// noteLimit tells the owner of a support address, once a day for each kind
// of send (forwards stop short of the shared cap, the owner's sends at it),
// that the daily sending limit was reached. Without it the only
// sign is a temporary error at the sender's mail server, which can look
// like a delivery problem far from the relay. The note itself is outside
// the cap, and at most two go out a day.
func (r *Relay) noteLimit(ctx context.Context, alias *mail.Address, kind string) {
	if alias == nil {
		return
	}
	n, err := r.store.CountEvents(ctx, eventLimitNote, kind, r.now().Add(-24*time.Hour))
	if err != nil {
		r.log.Error("count limit notes", "err", redact.Err(err))
		return
	}
	if n > 0 {
		return
	}
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" {
		return
	}
	// The note is counted before it is sent, so a failing send can't turn
	// every held message into another attempt.
	if err := r.store.AddEvent(ctx, eventLimitNote, kind); err != nil {
		r.log.Error("count limit note", "err", redact.Err(err))
		return
	}
	if err := r.send.Send(ctx, alias.Address, owner, r.limitNote(alias, owner, kind)); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send limit note", "err", redact.Err(err))
	}
}

func (r *Relay) limitNote(alias *mail.Address, owner, kind string) []byte {
	var b strings.Builder
	subject := "AliasZero reached its daily limit for your replies"
	if kind == eventSentUnproven {
		subject = "AliasZero reached its daily limit for mail from unchecked senders"
		b.WriteString("AliasZero has forwarded as much mail in the last 24 hours from senders " +
			"whose domain could not be checked as its daily sending limit allows for such mail. " +
			"Mail from senders whose domain checks out still reaches you, and your replies " +
			"still go out.\n\n" +
			"New mail from unchecked senders to " + alias.Address + " is not lost. The relay asks " +
			"the sender's mail server to try again later, and the mail reaches you once the count " +
			"for the last 24 hours drops below the limit.\n\n")
	} else if kind == eventSent {
		subject = "AliasZero reached its daily limit for forwarding mail to you"
		b.WriteString("AliasZero has sent as much mail in the last 24 hours as its daily " +
			"sending limit allows for forwards. Part of the limit stays free for your own " +
			"replies, so you can still answer the mail you already have.\n\n" +
			"New mail to " + alias.Address + " is not lost. The relay asks the sender's mail " +
			"server to try again later, and the mail reaches you once the count for the last " +
			"24 hours drops below the limit.\n\n")
	} else {
		b.WriteString("AliasZero has sent as much mail in the last 24 hours, forwards and " +
			"your replies together, as its daily sending limit allows.\n\n" +
			"Your new replies through " + alias.Address + " are not lost. The relay asks your mail " +
			"provider to try again later, and each reply goes out once the count for the last " +
			"24 hours drops below the limit. Until then your mail app or provider may show them " +
			"as delayed, for example with a temporary error such as \"421 4.3.0\". " +
			"Please don't send them again.\n\n")
	}
	b.WriteString("If you often need more, the relay's administrator can raise " +
		"ALIASZERO_DAILY_SEND_LIMIT. Keep it within the daily allowance of the service " +
		"that sends your mail, or that service will start refusing mail instead.\n\n" +
		"You get this note at most once a day.\n")
	return r.plainNote(alias, owner, subject, b.String())
}

// plainNote builds a short plain-text note from a support address to its
// owner.
func (r *Relay) plainNote(alias *mail.Address, owner, subject, text string) []byte {
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	_, _ = qp.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	_ = qp.Close()

	out := Outgoing{
		From:      &mail.Address{Name: aliasName(alias), Address: alias.Address},
		To:        &mail.Address{Address: owner},
		Subject:   mime.QEncoding.Encode("utf-8", subject),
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

// noteSendingService tells the owner, once a day, that the service that
// sends the relay's mail refused the relay, so held mail is not a silent
// delay. The note goes through the same service, so it reaches the owner
// only when the refusal was for one sending address or domain and not for
// the whole account. The log line is the sure record.
func (r *Relay) noteSendingService(ctx context.Context, rcpt string) {
	alias := r.aliasForRcpt(rcpt)
	if alias == nil {
		return
	}
	n, err := r.store.CountEvents(ctx, eventServiceNote, "", r.now().Add(-24*time.Hour))
	if err != nil || n > 0 {
		return
	}
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" {
		return
	}
	if err := r.store.AddEvent(ctx, eventServiceNote, ""); err != nil {
		r.log.Error("count sending service note", "err", redact.Err(err))
		return
	}
	text := "The service that sends AliasZero's mail refused the relay itself, before " +
		"any message was offered. This usually means its API key or password was " +
		"revoked or changed, or the sending domain is no longer verified there.\n\n" +
		"No mail is lost. The relay asks each sender's mail server to try again later, " +
		"and the mail goes out once the sending settings work again. Check the relay's " +
		"log for the service's answer.\n\nYou get this note at most once a day.\n"
	if err := r.send.Send(ctx, alias.Address, owner, r.plainNote(alias, owner,
		"AliasZero can't send mail right now", text)); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send sending service note", "err", redact.Err(err))
	}
}

// aliasForRcpt is the support address a message to rcpt belongs to: rcpt
// itself, or for a reply, start or confirm address the first support
// address on the same domain.
func (r *Relay) aliasForRcpt(rcpt string) *mail.Address {
	var first *mail.Address
	for _, a := range r.aliases() {
		if strings.EqualFold(a.Address, rcpt) {
			return a
		}
		if first == nil && r.domainOf(a.Address) == r.domainOf(rcpt) {
			first = a
		}
	}
	return first
}
