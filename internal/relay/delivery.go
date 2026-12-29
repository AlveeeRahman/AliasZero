package relay

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
	"golang.org/x/net/idna"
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
// an owner's own mailbox stops nothing: it is logged and listed in
// aliaszero failures.
//
// An event whose handling fails is forgotten again, so the provider's retry
// of it, after the error answer, is handled and not taken for a repeat.
func (r *Relay) HandleDeliveryEvent(ctx context.Context, id string, ev DeliveryEvent) (failed error) {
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
	from, perr := mail.ParseAddress(ev.From)
	if perr != nil || !r.ownDomain(from.Address) {
		// A provider account can send other mail too. Its events are
		// not the relay's business.
		r.log.Info("delivery event for mail the relay didn't send ignored", "kind", ev.Kind)
		return nil
	}
	if id != "" {
		key := r.store.Index("webhook", id)
		first, ferr := r.store.FirstTime(ctx, key)
		if ferr != nil {
			return ferr
		}
		if !first {
			return nil
		}
		defer func() {
			if failed == nil {
				return
			}
			if ferr := r.store.Forget(context.WithoutCancel(ctx), key); ferr != nil {
				r.log.Error("forget a delivery event that failed", "err", redact.Err(ferr))
			}
		}()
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
		if private.hasASCII(addr) {
			// The owner's own mailbox refused mail. Stopping mail to it
			// would cut the owner off, so it is only logged.
			r.log.Warn("an owner mailbox refused mail from the relay", "kind", ev.Kind, "detail", redact.Text(ev.Detail))
			// Listed in aliaszero failures, as a delivery report on the
			// owner's mailbox is: the service may now hold back every
			// forward to it without a word.
			if err := r.store.AddFailure(ctx, FailedForward, addr, ownMailboxEvent(ev.Kind)); err != nil {
				r.log.Error("record event on own mailbox", "err", redact.Err(err))
			}
			continue
		}
		if _, err := r.suppressed(ctx, addr); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err := r.store.Suppress(ctx, addr, reason); err != nil {
			return err
		}
		r.log.Warn("customer address stopped", "kind", ev.Kind)
		r.note(ctx, from, addr, reason)
	}
	return nil
}

// ownMailboxEvent is the line aliaszero failures shows for a delivery event
// on an owner's own mailbox.
func ownMailboxEvent(kind string) string {
	switch kind {
	case EventComplained:
		return "the sending service says a mail to your own mailbox was reported as spam by your own mailbox"
	case EventSuppressed:
		return "the sending service says it stopped sending to your own mailbox"
	}
	return "the sending service says a mail to your own mailbox was not delivered"
}

// suppressed is store.Suppressed for addr as given and, where they differ,
// for its forms with the domain in ASCII (A-label) and in Unicode
// (U-label). A provider can report a domain in either form, and a
// conversation can hold the other one (RFC 5890 section 2.3.2.4 makes them
// the same name). Only the lookup changes: rows are written as before.
func (r *Relay) suppressed(ctx context.Context, addr string) (store.Suppression, error) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	forms := []string{addr}
	for _, f := range []string{asciiAddr(addr), unicodeAddr(addr)} {
		if !slices.Contains(forms, f) {
			forms = append(forms, f)
		}
	}
	for _, f := range forms {
		s, err := r.store.Suppressed(ctx, f)
		if !errors.Is(err, store.ErrNotFound) {
			return s, err
		}
	}
	return store.Suppression{}, store.ErrNotFound
}

// unicodeAddr is addr in lower case with its domain in Unicode form, or as
// it is when the domain does not convert.
func unicodeAddr(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return addr
	}
	if u, err := idna.Lookup.ToUnicode(addr[at+1:]); err == nil {
		return strings.ToLower(addr[:at+1] + u)
	}
	return addr
}

// eventFrom is the support address of the conversation a sent message
// belongs to, found by its Message-ID, or "" when the relay never sent it.
// Only ids AliasZero made itself (NewMessageID, on one of its own domains)
// count: a forward's own id and the id a reply or start went out with. The
// id a forward's customer chose, which the store also knows a forward by,
// never matches, so a customer can't pick an id that names a conversation.
func (r *Relay) eventFrom(ctx context.Context, messageID string) string {
	id := firstID(messageID)
	if id == "" || !r.madeID(id) {
		return ""
	}
	token, err := r.store.RelayMadeThread(ctx, id)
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

// madeID reports whether id has the form NewMessageID gives it: 32 hex
// digits, an @ and one of the relay's domains.
func (r *Relay) madeID(id string) bool {
	left, dom, ok := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(id, "<"), ">"), "@")
	if !ok || len(left) != 32 || strings.Trim(left, "0123456789abcdef") != "" {
		return false
	}
	return r.ourDomain(strings.ToLower(dom))
}

// ownDomain reports whether addr is on one of the relay's domains.
func (r *Relay) ownDomain(addr string) bool {
	_, dom, ok := strings.Cut(addr, "@")
	return ok && r.ourDomain(dom)
}

// note sends the owner the note about a stopped address: at once, or, with
// Config.BackgroundNotes, after the event is recorded, so the provider's
// request does not wait for a mail to go out. The address is stopped either
// way, and a note that fails is listed in aliaszero failures.
func (r *Relay) note(ctx context.Context, from *mail.Address, addr, reason string) {
	if !r.cfg.BackgroundNotes {
		r.noteStopped(ctx, from, addr, reason)
		return
	}
	if !r.startNote() {
		r.log.Warn("bounce note not sent, the service is stopping; the address is stopped")
		return
	}
	go func() {
		defer r.notes.Done()
		nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), noteTime)
		defer cancel()
		r.noteStopped(nctx, from, addr, reason)
	}()
}

// startNote counts a note about to go out in the background, unless
// WaitNotes was called. Every r.notes.Add goes through it or, in
// NoteOwner, runs under r.ownerMu with the same check, so no Add from zero
// can race Wait (sync.WaitGroup).
func (r *Relay) startNote() bool {
	r.ownerMu.Lock()
	defer r.ownerMu.Unlock()
	if r.notesShut {
		return false
	}
	r.notes.Add(1)
	return true
}

// noteTime bounds a note sent in the background.
const noteTime = 3 * time.Minute

// WaitNotes waits until the notes sent in the background are out or ctx
// ends. The service calls it before it closes the database.
func (r *Relay) WaitNotes(ctx context.Context) {
	// NoteOwner is called from goroutines the HTTP server's shutdown does
	// not stop, so it adds to r.notes only before this point (sync.WaitGroup
	// needs an Add from zero to happen before Wait).
	r.ownerMu.Lock()
	r.notesShut = true
	r.ownerMu.Unlock()
	done := make(chan struct{})
	go func() {
		r.notes.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// noteStopped tells the owner of the support address from that mail to addr
// stopped. A failed note is only logged: the address is stopped either way.
// Notes go one at a time, so the daily limit holds when several are sent
// in the background at once.
func (r *Relay) noteStopped(ctx context.Context, from *mail.Address, addr, reason string) {
	r.noteMu.Lock()
	defer r.noteMu.Unlock()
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
	s, err := r.suppressed(ctx, addr)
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
