package relay

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strconv"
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

// eventRefusedNote counts the notes that tell an owner a customer's mail was
// refused on its way to them, in all and by sender.
const eventRefusedNote = "refused-note"

// refusedNoteDailyLimit caps those notes, so a stranger who keeps sending
// what the service refuses can't fill an owner's inbox.
const refusedNoteDailyLimit = 20

// refusedNoteSenderLimit caps the ones about mail from one sender, counted by
// the domain or network its hourly limits go by, so one sender can't use up
// the day's notes.
const refusedNoteSenderLimit = 5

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
	if kind == eventSentDomain {
		subject = "AliasZero reached its daily limit for mail from new or busy senders"
		b.WriteString("AliasZero has forwarded as much mail in the last 24 hours from one sending " +
			"domain, or from people writing for the first time, as its daily sending limit allows " +
			"for such mail. The rest of the limit stays free for the people you are already " +
			"talking with and for your own replies.\n\n" +
			"New mail to " + alias.Address + " from those senders is not lost. The relay asks " +
			"the sender's mail server to try again later, and the mail reaches you once the count " +
			"for the last 24 hours drops below the limit.\n\n")
	} else if kind == eventSentUnproven {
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
	text := "The service that sends AliasZero's mail refused the relay itself, not " +
		"one message. This usually means its API key or password was revoked or " +
		"changed, sending is paused there, or the sending domain is not verified.\n\n" +
		"No mail is lost. The relay asks each sender's mail server to try again later, " +
		"and the mail goes out once the sending settings work again. Check the relay's " +
		"log for the service's answer.\n\nYou get this note at most once a day.\n"
	if err := r.send.Send(ctx, alias.Address, owner, r.plainNote(alias, owner,
		"AliasZero can't send mail right now", text)); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send sending service note", "err", redact.Err(err))
	}
}

// noteRefusedForward tells the owner that a customer's mail was refused for
// good on its way to them, for example because Amazon SES does not take the
// file type of an attachment. The sending server gets the refusal too, but
// that bounce can go astray, and then nobody would know of the mail. dedupe
// is the mail's key and sender the key its hourly limits go by.
func (r *Relay) noteRefusedForward(ctx context.Context, alias *mail.Address, owner string, from, customer *mail.Address, msg *Message, dedupe, sender string, cause error) {
	if owner == "" || askedByMail(ctx) {
		return // noteNotReleased answers the owner who asked
	}
	since := r.now().Add(-24 * time.Hour)
	all, err := r.store.CountEvents(ctx, eventRefusedNote, "", since)
	if err != nil {
		r.log.Error("count refused mail notes", "err", redact.Err(err))
		return
	}
	same, err := r.store.CountEvents(ctx, eventRefusedNote, sender, since)
	if err != nil {
		r.log.Error("count refused mail notes", "err", redact.Err(err))
		return
	}
	if all >= refusedNoteDailyLimit || same >= refusedNoteSenderLimit {
		r.log.Warn("daily limit of refused mail notes reached", "all", all, "sender", same)
		return
	}
	// The same mail can come again when its answer got lost.
	if first, err := r.store.FirstTime(ctx, r.store.Index(eventRefusedNote, dedupe)); err != nil || !first {
		if err != nil {
			r.log.Error("record refused mail note", "err", redact.Err(err))
		}
		return
	}
	// Counted before it is sent, as in noteLimit.
	if err := r.store.AddEvent(ctx, eventRefusedNote, sender); err != nil {
		r.log.Error("count refused mail note", "err", redact.Err(err))
		return
	}
	if err := r.send.Send(ctx, alias.Address, owner, r.refusedNote(alias, owner, from, customer, msg, released(ctx), cause)); err != nil {
		// The refused forward is in the list of failed sends already.
		r.log.Error("send refused mail note", "err", redact.Err(err))
	}
}

func (r *Relay) refusedNote(alias *mail.Address, owner string, from, customer *mail.Address, msg *Message, held bool, cause error) []byte {
	var b strings.Builder
	b.WriteString("A mail ")
	if dmarcFailed(msg) {
		b.WriteString("that says it is ")
	}
	b.WriteString("from " + from.Address)
	if !sameAddr(from.Address, customer.Address) {
		b.WriteString(" (replies go to " + customer.Address + ")")
	}
	b.WriteString(" to " + alias.Address + " did not reach you. ")
	if r.cfg.BounceAddress {
		b.WriteString("The mail server of your own mailbox refused to take it.\n\n")
	} else {
		b.WriteString("The service that sends AliasZero's mail refused to take it.\n\n")
	}
	b.WriteString("Subject: " + oneLine(decodedSubject(msg)) + "\n")
	var te *textproto.Error
	if errors.As(cause, &te) {
		b.WriteString("The answer: " + strconv.Itoa(te.Code) + " " + oneLine(redact.Text(te.Msg)) + "\n")
	}
	if held {
		// ForwardReleased holds it again.
		b.WriteString("\nNothing was sent back to them. The mail is still held, and `aliaszero held` lists it. ")
	} else {
		b.WriteString("\nThe server that sent it was told that it was not delivered. ")
	}
	b.WriteString("If the answer is about a file, ask them to send it as a link or as another file type.\n")
	return r.plainNote(alias, owner, "A mail to you was refused", b.String())
}

// oneLine is s as one short line without hidden characters, for text a
// stranger wrote.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(c rune) rune {
		if c == '\n' || c == '\r' || c == '\t' {
			return ' '
		}
		if c != ' ' && hiddenRune(c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(s, "?"))), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "..."
	}
	return s
}

// aliasForRcpt is the support address a message to rcpt belongs to: rcpt
// itself, or for a reply, start or confirm address the first support
// address on the same domain.
func (r *Relay) aliasForRcpt(rcpt string) *mail.Address {
	var first *mail.Address
	for _, a := range r.aliases() {
		if sameAddr(a.Address, rcpt) {
			return a
		}
		if first == nil && r.domainOf(a.Address) == r.domainOf(rcpt) {
			first = a
		}
	}
	return first
}
