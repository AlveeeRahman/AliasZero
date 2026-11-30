// Package relay turns a support address into a two-way relay.
//
// A customer writes to support@example.com. The relay forwards the mail to
// the owner's own mailbox with Reply-To set to a reply address that names the
// conversation, such as reply+k3j...@example.com. The owner presses Reply in
// Gmail, Proton, Outlook or Apple Mail. That reply comes back to the relay,
// which checks that the owner really wrote it, removes every trace of the
// owner's mailbox from the header, and sends it to the customer from
// support@example.com with the threading headers the customer's mail app
// expects.
package relay

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// Sender delivers a built message. smtpout.Relay implements it.
type Sender interface {
	Send(ctx context.Context, from, rcpt string, raw []byte) error
}

// Rejected is a permanent refusal. The inbound Worker turns it into an SMTP
// rejection, so the sender learns the mail was not delivered.
type Rejected struct{ Reason string }

func (r Rejected) Error() string { return "rejected: " + r.Reason }

// Result says what the relay did with a message.
type Result string

const (
	Forwarded Result = "forwarded" // a customer's mail went to the owner
	Replied   Result = "replied"   // the owner's reply went to the customer
	Dropped   Result = "dropped"   // a mail loop was stopped
)

// Config is how one relay is set up.
type Config struct {
	Domain      string          // domain of the support addresses and reply addresses
	Aliases     []*mail.Address // support addresses, for example "BuildForPeople Support <support@buildforpeople.dev>"
	Owners      []string        // owner mailboxes allowed to reply, lower case
	ForwardTo   string          // where customer mail goes, normally Owners[0]
	ReplyPrefix string          // local part prefix of reply addresses, for example "reply+"
	RequireDKIM bool            // check the owner's DKIM signature (keep on outside tests)
	LookupTXT   LookupTXT       // nil uses the system resolver
}

// Relay handles inbound mail.
type Relay struct {
	cfg   Config
	store *store.Store
	send  Sender
	log   *slog.Logger
	now   func() time.Time
}

// New makes a relay.
func New(cfg Config, st *store.Store, send Sender, log *slog.Logger) *Relay {
	if log == nil {
		log = slog.Default()
	}
	return &Relay{cfg: cfg, store: st, send: send, log: log, now: time.Now}
}

var tokenEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// newToken is 100 random bits in lower-case base32, because mail systems may
// change the case of a local part.
func newToken() string {
	b := make([]byte, 13)
	_, _ = rand.Read(b)
	return tokenEnc.EncodeToString(b)[:20]
}

func (r *Relay) replyAddress(token string) string {
	return r.cfg.ReplyPrefix + token + "@" + r.cfg.Domain
}

// Handle processes one message that arrived for envelope recipient rcpt.
func (r *Relay) Handle(ctx context.Context, rcpt string, raw []byte) (Result, error) {
	rcpt = strings.ToLower(strings.TrimSpace(rcpt))
	local, domain, ok := strings.Cut(rcpt, "@")
	if !ok || domain != strings.ToLower(r.cfg.Domain) {
		return "", Rejected{"unknown recipient"}
	}
	msg, err := Parse(raw)
	if err != nil {
		return "", Rejected{"malformed message"}
	}
	if token, ok := strings.CutPrefix(local, strings.ToLower(r.cfg.ReplyPrefix)); ok {
		return r.ownerReply(ctx, token, msg, raw)
	}
	for _, a := range r.cfg.Aliases {
		if strings.EqualFold(a.Address, rcpt) {
			return r.customerMail(ctx, a, msg)
		}
	}
	return "", Rejected{"unknown recipient"}
}

func (r *Relay) isOurs(addr string) bool {
	addr = strings.ToLower(addr)
	return strings.HasSuffix(addr, "@"+strings.ToLower(r.cfg.Domain))
}

// customerMail forwards a customer's message to the owner.
func (r *Relay) customerMail(ctx context.Context, alias *mail.Address, msg *Message) (Result, error) {
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		return "", Rejected{"no valid From address"}
	}
	// Mail from our own domain is a loop: the forward or a reply came back.
	if r.isOurs(from.Address) {
		r.log.Warn("loop stopped", "from", from.Address)
		return Dropped, nil
	}
	// Answers go to Reply-To when the customer set one.
	customer := from
	if rt, err := mail.ParseAddress(msg.Header.Get("Reply-To")); err == nil && !r.isOurs(rt.Address) {
		customer = rt
	}

	msgID := firstID(msg.Header.Get("Message-Id"))
	if msgID == "" {
		msgID = NewMessageID(r.cfg.Domain)
	}
	token, err := r.findThread(ctx, msg)
	if err != nil {
		return "", err
	}
	if token != "" {
		if t, err := r.store.Thread(ctx, token); err != nil || !strings.EqualFold(t.CustomerAddr, customer.Address) {
			token = "" // a different sender quoted someone else's thread: start fresh
		}
	}
	// An answer whose ids are all unknown, for example because the SMTP
	// provider gave our message an id of its own, continues the customer's
	// latest conversation. A fresh message without references starts a new one.
	if token == "" && (msg.Header.Get("In-Reply-To") != "" || msg.Header.Get("References") != "") {
		t, err := r.store.LatestThread(ctx, alias.String(), customer.Address)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		token = t
	}
	if token == "" {
		token = newToken()
		err := r.store.CreateThread(ctx, store.Thread{
			Token: token, Alias: alias.String(), CustomerName: DisplayName(customer), CustomerAddr: strings.ToLower(customer.Address),
		})
		if err != nil {
			return "", fmt.Errorf("create thread: %w", err)
		}
	}
	if err := r.store.AddMessage(ctx, token, msgID, msgID); err != nil {
		return "", fmt.Errorf("add message: %w", err)
	}
	_ = r.store.Touch(ctx, token)

	date, err := mail.ParseDate(msg.Header.Get("Date"))
	if err != nil {
		date = r.now()
	}
	// The forward keeps the customer's Message-ID and references, so the
	// owner's mail app threads it, and the owner's reply refers to ids the
	// customer knows.
	out := Outgoing{
		From:       &mail.Address{Name: DisplayName(from) + " via " + aliasName(alias), Address: alias.Address},
		To:         &mail.Address{Address: r.cfg.ForwardTo},
		ReplyTo:    &mail.Address{Name: DisplayName(customer), Address: r.replyAddress(token)},
		Subject:    msg.Header.Get("Subject"),
		Date:       date,
		MessageID:  msgID,
		InReplyTo:  msg.Header.Get("In-Reply-To"),
		References: MessageIDs(msg.Header.Get("References")),
		Extra: [][2]string{
			{"X-AliasZero-From", customer.Address},
			{"X-AliasZero-To", alias.Address},
		},
	}
	if err := r.send.Send(ctx, alias.Address, r.cfg.ForwardTo, out.Build(msg)); err != nil {
		return "", fmt.Errorf("forward: %w", err)
	}
	r.log.Info("forwarded", "thread", token, "alias", alias.Address)
	return Forwarded, nil
}

func aliasName(a *mail.Address) string {
	if a.Name != "" {
		return DisplayName(a)
	}
	return a.Address
}

// findThread looks for a known id among In-Reply-To and References, newest
// first.
func (r *Relay) findThread(ctx context.Context, msg *Message) (string, error) {
	ids := append(MessageIDs(msg.Header.Get("In-Reply-To")), reverse(MessageIDs(msg.Header.Get("References")))...)
	for _, id := range ids {
		token, _, err := r.store.Lookup(ctx, id)
		if err == nil {
			return token, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
	}
	return "", nil
}

// ownerReply sends the owner's reply to the customer as the support address.
func (r *Relay) ownerReply(ctx context.Context, token string, msg *Message, raw []byte) (Result, error) {
	t, err := r.store.Thread(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		return "", Rejected{"unknown or expired conversation"}
	}
	if err != nil {
		return "", err
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		return "", Rejected{"no valid From address"}
	}
	if !r.isOwner(from.Address) {
		r.log.Warn("reply from a stranger refused", "thread", token)
		return "", Rejected{"this address only accepts replies from the mailbox owner"}
	}
	if r.cfg.RequireDKIM {
		_, fromDomain, _ := strings.Cut(from.Address, "@")
		if err := VerifyOwner(raw, fromDomain, r.cfg.LookupTXT); err != nil {
			r.log.Warn("reply failed sender check", "thread", token, "err", err)
			return "", Rejected{"the reply could not be verified as coming from the mailbox owner"}
		}
	}
	alias, err := mail.ParseAddress(t.Alias)
	if err != nil {
		return "", fmt.Errorf("stored alias: %w", err)
	}

	// Map every id the owner's mail app put in the header to the id the
	// customer saw, and drop ids the customer never saw.
	var refs []string
	seen := map[string]bool{}
	for _, id := range append(MessageIDs(msg.Header.Get("References")), MessageIDs(msg.Header.Get("In-Reply-To"))...) {
		tok, outward, err := r.store.Lookup(ctx, id)
		if err != nil || tok != token || seen[outward] {
			continue
		}
		seen[outward] = true
		refs = append(refs, outward)
	}
	inReplyTo := ""
	if ids := MessageIDs(msg.Header.Get("In-Reply-To")); len(ids) > 0 {
		if tok, outward, err := r.store.Lookup(ctx, ids[0]); err == nil && tok == token {
			inReplyTo = outward
		}
	}
	if inReplyTo == "" {
		if inReplyTo, err = r.store.LastOutwardID(ctx, token); err != nil {
			return "", fmt.Errorf("last message: %w", err)
		}
		if !seen[inReplyTo] {
			refs = append(refs, inReplyTo)
		}
	}

	outID := NewMessageID(r.cfg.Domain)
	ownerID := firstID(msg.Header.Get("Message-Id"))
	if ownerID == "" {
		ownerID = outID
	}
	out := Outgoing{
		From:       alias,
		To:         &mail.Address{Name: t.CustomerName, Address: t.CustomerAddr},
		Subject:    msg.Header.Get("Subject"),
		Date:       r.now(),
		MessageID:  outID,
		InReplyTo:  inReplyTo,
		References: refs,
	}
	if err := r.send.Send(ctx, alias.Address, t.CustomerAddr, out.Build(msg)); err != nil {
		return "", fmt.Errorf("send reply: %w", err)
	}
	if err := r.store.AddMessage(ctx, token, ownerID, outID); err != nil {
		r.log.Error("reply sent but not recorded", "thread", token, "err", err)
	}
	_ = r.store.Touch(ctx, token)
	r.log.Info("replied", "thread", token, "alias", alias.Address)
	return Replied, nil
}

func (r *Relay) isOwner(addr string) bool {
	addr = strings.ToLower(addr)
	for _, o := range r.cfg.Owners {
		if addr == o {
			return true
		}
	}
	return false
}

func firstID(v string) string {
	if ids := MessageIDs(v); len(ids) > 0 {
		return ids[0]
	}
	return ""
}

func reverse(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}
