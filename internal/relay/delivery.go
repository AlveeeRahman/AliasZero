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

// Kinds of delivery event a mail provider reports after it accepted a
// message. They come from the provider's webhook, not from SMTP.
const (
	EventBounced    = "bounced"    // the receiving server refused the message
	EventComplained = "complained" // the recipient marked it as spam
	EventSuppressed = "suppressed" // the provider would not send to the address
	EventDelayed    = "delayed"    // delivery is being retried
	EventFailed     = "failed"     // the provider could not send it
	EventDelivered  = "delivered"  // the receiving server took it
)

// DeliveryEvent is one report from the mail provider about a message the
// relay sent.
type DeliveryEvent struct {
	Kind      string   // one of the Event kinds, or "" for one the relay ignores
	Permanent bool     // the address should get no more mail
	From      string   // the From of the message
	To        []string // its recipients
	MessageID string
	Detail    string // the provider's reason, for the log
}

// eventBounceNote counts notes telling an owner that a customer's address
// stopped taking mail.
const eventBounceNote = "bounce-note"

// bounceNoteDailyLimit caps those notes, so a burst of events can't fill an
// owner's inbox.
const bounceNoteDailyLimit = 20

// HandleDeliveryEvent records a provider's report on a message the relay
// sent. id is the provider's event id: an event seen before is ignored, so
// the provider may send it again. A permanent bounce, a spam complaint or a
// suppression from a customer's address stops every later reply and start
// to that address, and the owner gets one short note about it. A bounce from
// an owner's own mailbox is only logged.
func (r *Relay) HandleDeliveryEvent(ctx context.Context, id string, ev DeliveryEvent) error {
	if ev.Kind == "" {
		return nil
	}
	r.refresh(ctx)
	if strings.TrimSpace(ev.From) == "" && ev.MessageID != "" {
		// Some services (SendGrid) send events without the From. The
		// Message-ID, or AliasZero's own id that the service echoes back,
		// names a message the relay sent, and so its conversation.
		ev.From = r.eventFrom(ctx, ev.MessageID)
	}
	from, err := mail.ParseAddress(ev.From)
	if err != nil || !r.ownDomain(from.Address) {
		// A provider account can send other mail too. Its events are
		// not the relay's business.
		r.log.Info("delivery event for mail the relay didn't send ignored", "kind", ev.Kind)
		return nil
	}
	if id != "" {
		key := r.store.Index("webhook", id)
		first, err := r.store.FirstTime(ctx, key)
		if err != nil {
			return err
		}
		if !first {
			return nil
		}
	}
	r.sent(ctx, "delivery-"+ev.Kind)
	if !ev.Permanent {
		r.log.Info("delivery event", "kind", ev.Kind, "detail", redact.Text(ev.Detail))
		return nil
	}
	reason := map[string]string{EventBounced: store.SuppressBounced, EventComplained: store.SuppressComplained}[ev.Kind]
	if reason == "" {
		reason = store.SuppressProvider
	}
	private := group{owners: r.privateAddresses()}
	for _, to := range ev.To {
		a, err := mail.ParseAddress(to)
		if err != nil {
			continue
		}
		addr := strings.ToLower(a.Address)
		if private.has(addr) {
			// The owner's own mailbox refused mail. Stopping mail to it
			// would cut the owner off, so it is only logged.
			r.log.Warn("an owner mailbox refused mail from the relay", "kind", ev.Kind, "detail", redact.Text(ev.Detail))
			// Listed in aliaszero failures, as a delivery report on the
			// owner's mailbox is: the service may now hold back every
			// forward to it without a word.
			if err := r.store.AddFailure(ctx, FailedForward, addr, strings.TrimSpace("the sending service says a mail to your own mailbox was not delivered, "+ev.Kind)); err != nil {
				r.log.Error("record event on own mailbox", "err", redact.Err(err))
			}
			continue
		}
		if _, err := r.store.Suppressed(ctx, addr); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err := r.store.Suppress(ctx, addr, reason); err != nil {
			return err
		}
		r.log.Warn("customer address stopped", "kind", ev.Kind)
		r.noteStopped(ctx, from, addr, reason)
	}
	return nil
}

// eventFrom is the support address of the conversation a sent message
// belongs to, found by its Message-ID, or "" when the relay never sent it.
// A Message-ID is matched both as the id the message arrived with and as
// the one the receiver saw (store.Lookup).
func (r *Relay) eventFrom(ctx context.Context, messageID string) string {
	id := firstID(messageID)
	if id == "" {
		return ""
	}
	token, _, err := r.store.Lookup(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			r.log.Error("look up the message of a delivery event", "err", redact.Err(err))
		}
		return ""
	}
	t, err := r.store.Thread(ctx, token)
	if err != nil {
		return ""
	}
	return t.Alias
}

// ownDomain reports whether addr is on one of the relay's domains.
func (r *Relay) ownDomain(addr string) bool {
	_, dom, ok := strings.Cut(addr, "@")
	return ok && r.ourDomain(dom)
}

// noteStopped tells the owner of the support address from that mail to addr
// stopped. A failed note is only logged: the address is stopped either way.
func (r *Relay) noteStopped(ctx context.Context, from *mail.Address, addr, reason string) {
	n, err := r.store.CountEvents(ctx, eventBounceNote, "", r.now().Add(-24*time.Hour))
	if err != nil {
		r.log.Error("count bounce notes", "err", redact.Err(err))
		return
	}
	if n >= bounceNoteDailyLimit {
		r.log.Warn("daily limit of bounce notes reached", "limit", bounceNoteDailyLimit)
		return
	}
	alias := r.aliasByAddress(from.Address)
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" {
		return
	}
	if err := r.send.Send(ctx, alias.Address, owner, r.stoppedNote(alias, owner, addr, reason)); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send bounce note", "err", redact.Err(err))
		return
	}
	r.sent(ctx, eventBounceNote)
}

// aliasByAddress is the support address with this address, or the first
// support address when none matches (a reply address, for example).
func (r *Relay) aliasByAddress(addr string) *mail.Address {
	for _, a := range r.aliases() {
		if strings.EqualFold(a.Address, addr) {
			return a
		}
	}
	if a := r.aliases(); len(a) > 0 {
		return a[0]
	}
	return &mail.Address{Address: addr}
}

func (r *Relay) stoppedNote(alias *mail.Address, owner, addr, reason string) []byte {
	why := map[string]string{
		store.SuppressBounced:    "the receiving mail server refused mail to it for good",
		store.SuppressComplained: "the person marked your mail as spam",
		store.SuppressProvider:   "the mail provider won't send to it any more",
	}[reason]
	var b strings.Builder
	b.WriteString("AliasZero stopped sending to " + addr + " because " + why + ".\n\n")
	b.WriteString("Your replies and new mails to this address are refused from now on, " +
		"so they can't hurt your domain's sending reputation. " +
		"Mail from this person still reaches you.\n\n")
	b.WriteString("If the address works again, or the person asks for your mail, the relay's " +
		"administrator can allow it with:\n\n    aliaszero unsuppress " + addr + "\n")

	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	_, _ = qp.Write([]byte(strings.ReplaceAll(b.String(), "\n", "\r\n")))
	_ = qp.Close()

	out := Outgoing{
		From:      &mail.Address{Name: aliasName(alias), Address: alias.Address},
		To:        &mail.Address{Address: owner},
		Subject:   mime.QEncoding.Encode("utf-8", "Stopped sending to "+addr),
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

// refuseSuppressed refuses an owner's reply or start to a stopped address.
func (r *Relay) refuseSuppressed(ctx context.Context, addr string) error {
	s, err := r.store.Suppressed(ctx, addr)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	what := map[string]string{
		store.SuppressBounced:    "the receiving mail server refused mail to it",
		store.SuppressComplained: "the person marked your mail as spam",
		store.SuppressProvider:   "the mail provider won't send to it",
	}[s.Reason]
	r.log.Info("mail to a stopped address refused", "reason", s.Reason)
	return Rejected{"AliasZero stopped sending to this address on " + s.At.UTC().Format("2006-01-02") +
		" because " + what + ". Ask the relay's administrator to run aliaszero unsuppress with the address if it should get mail again"}
}
