package relay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// StartMarker begins the part of a start address after the reply prefix.
// A start address lets the owner write first, or answer someone who wrote
// to the owner's own mailbox instead of the support address:
//
//	reply+new.jane=customer.example@example.com
//
// writes to jane@customer.example from the support address. A reply token
// never contains a dot, so a start address can't be mistaken for one.
const StartMarker = "new."

// StartAddress is the start address for customer, or "" when customer is
// not a plain address.
func StartAddress(prefix, domain, customer string) string {
	a, err := mail.ParseAddress(customer)
	if err != nil {
		return ""
	}
	local, dom, ok := strings.Cut(strings.ToLower(a.Address), "@")
	if !ok || local == "" || dom == "" || strings.ContainsAny(local, " \"") {
		return ""
	}
	return strings.ToLower(prefix) + StartMarker + local + "=" + dom + "@" + strings.ToLower(domain)
}

// parseStart reads the customer address out of the part of a start address
// after the marker. The last "=" stands for the "@", because a domain never
// contains one.
func parseStart(spec string) (string, bool) {
	i := strings.LastIndexByte(spec, '=')
	if i <= 0 || i == len(spec)-1 {
		return "", false
	}
	addr := spec[:i] + "@" + spec[i+1:]
	a, err := mail.ParseAddress(addr)
	if err != nil || !strings.EqualFold(a.Address, addr) || !strings.Contains(spec[i+1:], ".") {
		return "", false
	}
	return strings.ToLower(a.Address), true
}

// ownerStart sends a message the owner wrote to a start address to the
// customer it names, from the support address. It joins the customer's open
// conversation or starts one, so the customer's answer reaches the owner the
// usual way, with a reply address.
func (r *Relay) ownerStart(ctx context.Context, rcpt, spec string, msg *Message, raw []byte) (Result, error) {
	customer, ok := parseStart(spec)
	if !ok {
		return "", Rejected{"this start address does not name a valid address, write it as " + r.cfg.ReplyPrefix + StartMarker + "name=example.org@" + r.cfg.Domain}
	}
	if r.isOurs(customer) || r.isOwner(customer) {
		return "", Rejected{"a start address can't name the support domain or your own mailbox"}
	}
	if len(r.cfg.Aliases) == 0 {
		return "", Rejected{"no support address is set up"}
	}
	if err := r.checkOwnerMail(msg, raw, rcpt, "start"); errors.Is(err, errAutomatic) {
		return Dropped, nil
	} else if err != nil {
		return "", err
	}
	ownerID := firstID(msg.Header.Get("Message-Id"))
	dedupe := ownerID
	if dedupe == "" {
		sum := sha256.Sum256(raw)
		dedupe = "sha256:" + hex.EncodeToString(sum[:])
	}
	if _, _, err := r.store.Lookup(ctx, dedupe); err == nil {
		r.log.Info("duplicate start ignored")
		return Replied, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if err := r.underDailyLimit(ctx); err != nil {
		return "", err
	}
	alias := r.cfg.Aliases[0]

	token, err := r.store.LatestThread(ctx, alias.String(), customer)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if token == "" {
		token = newToken()
		if err := r.store.CreateThread(ctx, store.Thread{Token: token, Alias: alias.String(),
			CustomerName: startName(msg, rcpt), CustomerAddr: customer}); err != nil {
			return "", fmt.Errorf("create thread: %w", err)
		}
	}

	// Keep the ids the customer can know, such as the customer's own mail the
	// owner is answering, and drop ids made by the owner's mail provider.
	var refs []string
	seen := map[string]bool{}
	keep := func(id string) {
		if !seen[id] && !r.ownerMadeID(id) {
			seen[id] = true
			refs = append(refs, id)
		}
	}
	for _, id := range MessageIDs(msg.Header.Get("References")) {
		keep(id)
	}
	inReplyTo := ""
	if ids := MessageIDs(msg.Header.Get("In-Reply-To")); len(ids) > 0 && !r.ownerMadeID(ids[0]) {
		inReplyTo = ids[0]
		keep(ids[0])
	}
	if last, err := r.store.LastOutwardID(ctx, token); err == nil {
		keep(last)
		if inReplyTo == "" {
			inReplyTo = last
		}
	}

	body, err := r.scrubLeaks(msg, alias.Address, r.replyAddress(token))
	if err != nil {
		return "", err
	}
	outID := NewMessageID(r.cfg.Domain)
	out := Outgoing{
		From:       alias,
		To:         &mail.Address{Address: customer},
		Subject:    msg.Header.Get("Subject"),
		Date:       r.now(),
		MessageID:  outID,
		InReplyTo:  inReplyTo,
		References: refs,
	}
	if err := r.send.Send(ctx, alias.Address, customer, out.Build(&Message{Header: msg.Header, Body: body})); err != nil {
		return "", fmt.Errorf("send start: %s", redact.Err(err))
	}
	r.sent(ctx)
	if ownerID == "" {
		ownerID = dedupe
	}
	if err := r.store.AddMessage(ctx, token, ownerID, outID); err != nil {
		r.log.Error("start sent but not recorded", "thread", redact.Token(token), "err", redact.Err(err))
	}
	_ = r.store.Touch(ctx, token)
	r.log.Info("started", "thread", redact.Token(token), "alias", alias.Address)
	return Replied, nil
}

// ownerMadeID reports whether a Message-ID was made under one of the owner's
// mail domains, so passing it on would name the owner's provider.
func (r *Relay) ownerMadeID(id string) bool {
	at := strings.LastIndexByte(id, '@')
	if at < 0 {
		return false
	}
	dom := strings.ToLower(strings.Trim(id[at+1:], "<>"))
	for _, o := range append(append([]string(nil), r.cfg.Owners...), r.cfg.ForwardTo) {
		if _, od, ok := strings.Cut(o, "@"); ok && od != "" && (dom == od || strings.HasSuffix(dom, "."+od)) {
			return true
		}
	}
	return false
}

// startName is the display name the owner gave the start address, unless it
// is only an address.
func startName(msg *Message, rcpt string) string {
	for _, h := range []string{"To", "Cc"} {
		list, err := mail.ParseAddressList(msg.Header.Get(h))
		if err != nil {
			continue
		}
		for _, a := range list {
			if strings.EqualFold(a.Address, rcpt) && a.Name != "" && !strings.Contains(a.Name, "@") {
				return a.Name
			}
		}
	}
	return ""
}
