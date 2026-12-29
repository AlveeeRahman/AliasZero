package relay

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/shield"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// StartMarker begins the part of a start address after the reply prefix.
// A start address lets the owner write first, or answer someone who wrote
// to the owner's own mailbox instead of the support address:
//
//	reply+new.jane=customer.example@example.com
//
// writes to jane@customer.example from the support address. When the
// writing mailbox answers for more than one support address, the local part
// of the one to write as can follow after one more "=":
//
//	reply+new.jane=customer.example=founder@example.com
//
// writes as founder@example.com. Without it the start goes out as the first
// address in ALIASZERO_ALIASES that the mailbox answers for. A reply token
// never contains a dot, so a start address can't be mistaken for one.
const StartMarker = "new."

// StartAddress is the start address for customer, or "" when customer is
// not a plain address.
func StartAddress(prefix, domain, customer string) string {
	a, err := mail.ParseAddress(customer)
	if err != nil {
		return ""
	}
	local, dom, ok := strings.Cut(asciiLower(a.Address), "@")
	if !ok || local == "" || dom == "" || strings.ContainsAny(local, " \"") {
		return ""
	}
	return asciiLower(prefix) + StartMarker + local + "=" + dom + "@" + asciiLower(domain)
}

// StartAddressAs is StartAddress for writing as the support address whose
// local part is as, for example "founder". An empty as gives StartAddress.
func StartAddressAs(prefix, domain, customer, as string) string {
	s := StartAddress(prefix, domain, customer)
	as = asciiLower(strings.TrimSpace(as))
	if s == "" || as == "" {
		return s
	}
	at := strings.LastIndexByte(s, '@')
	return s[:at] + "=" + as + s[at:]
}

// parseStart reads the part of a start address after the marker: the
// customer, and the local part of the support address to write as when the
// spec ends in "=" and one of locals. as is "" when the spec names none.
func parseStart(spec string, locals map[string]bool) (customer, as string, ok bool) {
	if i := strings.LastIndexByte(spec, '='); i > 0 && locals[asciiLower(spec[i+1:])] {
		if c, ok := parseCustomer(spec[:i]); ok {
			return c, asciiLower(spec[i+1:]), true
		}
	}
	c, ok := parseCustomer(spec)
	return c, "", ok
}

// parseCustomer reads the customer address out of a start spec. The last
// "=" stands for the "@", because a domain never contains one.
func parseCustomer(spec string) (string, bool) {
	i := strings.LastIndexByte(spec, '=')
	if i <= 0 || i == len(spec)-1 {
		return "", false
	}
	addr := spec[:i] + "@" + spec[i+1:]
	a, err := mail.ParseAddress(addr)
	// Only A to Z are folded, as everywhere else addresses are compared
	// (fold.go): Unicode folding would name another mailbox.
	if err != nil || asciiLower(a.Address) != asciiLower(addr) || !strings.Contains(spec[i+1:], ".") {
		return "", false
	}
	return asciiLower(a.Address), true
}

// customerAddresses undoes in the owner's answer what answerAddresses and
// the shield did in the forward. The customer's calendar gets its own
// organizer back, and a quoted start address is again the address the
// customer wrote. The address that releases a kept original is the owner's
// own business, so it becomes the support address. Signed parts stay as
// they are.
func (r *Relay) customerAddresses(h textproto.MIMEHeader, body []byte, alias *mail.Address, replyAddr, customer string) (textproto.MIMEHeader, []byte) {
	if r.cfg.ReplyPrefix == "" {
		return h, body
	}
	var doms []string
	for _, d := range r.domains() {
		doms = append(doms, regexp.QuoteMeta(d))
	}
	// A "+" and the "@" may be written as in a mailto link or in HTML.
	prefix := strings.ReplaceAll(regexp.QuoteMeta(r.cfg.ReplyPrefix), `\+`, `(?:\+|%2B|&#43;)`)
	re, err := regexp.Compile(`(?i)(^|[^a-z0-9._%+=-]|%3A)` + prefix + `(` + regexp.QuoteMeta(StartMarker) + `|` + regexp.QuoteMeta(ReleaseMarker) + `)` +
		`([^\s"'<>@:;,?]{3,400}?)(?:@|%40)(` + strings.Join(doms, "|") + `)($|[^a-z0-9.-]|\.(?:$|[^a-z0-9-]))`)
	if err != nil {
		return h, body
	}
	starts := func(b []byte) []byte {
		return re.ReplaceAllFunc(b, func(m []byte) []byte {
			sub := re.FindSubmatch(m)
			if strings.EqualFold(string(sub[2]), ReleaseMarker) {
				return append(append(append([]byte{}, sub[1]...), alias.Address...), sub[5]...)
			}
			spec, err := url.PathUnescape(string(sub[3]))
			if err != nil {
				return m
			}
			addr, _, ok := parseStart(spec, r.aliasLocals(asciiLower(string(sub[4]))))
			if !ok || !plainAddress(addr) || strings.ContainsAny(addr, "&'%") {
				return m
			}
			return append(append(append([]byte{}, sub[1]...), addr...), sub[5]...)
		})
	}
	s := &scrubber{}
	s.withOrganizer(replyAddr, customer)
	line := func(l string) string {
		b, _ := s.calendarOrganizer([]byte(l))
		return string(starts(b))
	}
	h, body, err = shield.EditText(h, body, line, starts)
	if err != nil {
		r.log.Error("quoted addresses in a reply not changed back", "why", redact.Err(err))
	}
	return h, body
}

// ownerStart sends a message the owner wrote to a start address to the
// customer it names, from the support address. It joins the customer's open
// conversation or starts one, so the customer's answer reaches the owner the
// usual way, with a reply address.
func (r *Relay) ownerStart(ctx context.Context, rcpt, spec string, msg *Message, raw []byte) (Result, error) {
	// reply+new.founder@ names a support address and no person: a Subject
	// start, with the person at the front of the Subject.
	dom := r.domainOf(rcpt)
	if !strings.Contains(spec, "=") {
		if alias := r.aliasByLocal(spec, dom); alias != nil {
			// Here, unlike at the support address itself, mail that fails
			// the owner checks has nowhere else to go, so it gets the
			// stranger's permanent refusal.
			res, err := r.subjectStart(ctx, alias, rcpt, msg, raw)
			if errors.Is(err, errNotOwnerStart) {
				return "", Rejected{notOwner}
			}
			return res, err
		}
	}
	customer, as, ok := parseStart(spec, r.aliasLocals(dom))
	if !ok {
		return "", Rejected{"this start address does not name a valid address, write it as " + r.cfg.ReplyPrefix + StartMarker + "name=example.org@" + dom +
			", or " + r.cfg.ReplyPrefix + StartMarker + "name=example.org=support@" + dom + " to choose which support address it comes from"}
	}
	// The sender is checked first, so only the owner learns whether a
	// start address names the owner's own mailbox.
	chk, err := r.checkOwnerMail(ctx, msg, raw, rcpt, "start", r.allOwners())
	if errors.Is(err, errAutomatic) {
		return Dropped, nil
	} else if err != nil {
		return "", err
	}
	if r.isOurs(customer) || r.isOwner(customer) {
		return "", Rejected{"a start address can't name the support domain or your own mailbox"}
	}
	msg, wanted, err := r.openStart(msg)
	if err != nil {
		return "", err
	}
	// A start goes out as the support address the writing mailbox
	// answers for, never as another one.
	from, _ := mail.ParseAddress(msg.Header.Get("From")) // checked by checkOwnerMail
	owner := strings.ToLower(from.Address)
	alias := r.aliasFor(owner, dom)
	if as != "" {
		alias = r.aliasByLocal(as, dom)
		if alias == nil || !r.groupFor(alias.Address).has(owner) {
			return "", Rejected{"your mailbox does not answer for " + as + "@" + dom + ", so it can't write as it"}
		}
	}
	if alias == nil {
		return "", Rejected{"no support address on " + dom + " is set up for your mailbox"}
	}
	ownerID := firstID(msg.Header.Get("Message-Id"))
	dedupe := ownerID
	if dedupe == "" {
		dedupe = rawKey(raw)
	}
	// One owner mail to two start addresses arrives once for each, with
	// one Message-ID. It is a duplicate only for the customer it already
	// went to. The first send is recorded under the Message-ID, later ones
	// under the Message-ID and the customer.
	if dup, err := r.startSent(ctx, dedupe, dedupe+" "+customer, customer); err != nil {
		return "", err
	} else if dup {
		r.log.Info("duplicate start ignored")
		return Replied, nil
	}
	if !chk.toSigned {
		return r.holdStart(ctx, alias, rcpt, customer, owner, ownerID, msg, raw)
	}
	return r.sendStart(ctx, alias, customer, startName(msg, rcpt), nil, dedupe, msg, wanted)
}

// sendStart sends an owner's start mail to customer from alias. name is the
// customer's display name for a new conversation. subject, when not nil,
// replaces the mail's Subject. dedupe is the mail's Message-ID, or the hash
// of the whole mail when it has none. wanted says the owner's mail arrived
// encrypted, so it goes on encrypted when the customer publishes a key.
func (r *Relay) sendStart(ctx context.Context, alias *mail.Address, customer, name string, subject *string, dedupe string, msg *Message, wanted bool) (Result, error) {
	perCustomer := dedupe + " " + customer
	// Every way into sendStart opens the mail first. This check keeps
	// encrypted mail from reaching the send step if one ever does not.
	if pgp.Encrypted(content(msg.Header), msg.Body) {
		opened, w, err := r.openStart(msg)
		if err != nil {
			return "", err
		}
		msg, wanted = opened, wanted || w
	}
	if err := r.underDailyLimit(ctx, eventOwnerSent, alias); err != nil {
		return "", err
	}
	if err := r.refuseSuppressed(ctx, customer); err != nil {
		return "", err
	}

	token, err := r.store.LatestThread(ctx, alias.String(), customer)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if token == "" {
		token = newToken()
		if err := r.store.CreateThread(ctx, store.Thread{Token: token, Alias: alias.String(),
			CustomerName: name, CustomerAddr: customer}); err != nil {
			return "", fmt.Errorf("create thread: %w", err)
		}
	}

	// Keep only ids the customer can know: an id this conversation
	// recorded, as the customer saw it, or an id made under the customer's
	// own domain, such as the customer's mail the owner is answering. Ids
	// made by the owner's mail provider are dropped, also when the owner's
	// mailbox is on a domain of its own hosted by a big provider.
	var refs []string
	seen := map[string]bool{}
	known := func(id string) string {
		if r.ownerMadeID(id) {
			return ""
		}
		if tok, outward, err := r.store.Lookup(ctx, id); err == nil {
			if tok == token {
				return outward
			}
			return ""
		}
		if customerMadeID(id, customer) {
			return id
		}
		return ""
	}
	keep := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			refs = append(refs, id)
		}
	}
	for _, id := range MessageIDs(msg.Header.Get("References")) {
		keep(known(id))
	}
	inReplyTo := ""
	if ids := MessageIDs(msg.Header.Get("In-Reply-To")); len(ids) > 0 {
		inReplyTo = known(ids[0])
		keep(inReplyTo)
	}
	if last, err := r.store.LastOutwardID(ctx, token); err == nil {
		keep(last)
		if inReplyTo == "" {
			inReplyTo = last
		}
	}

	head, body, err := r.scrubLeaks(msg, alias, r.replyAddress(token, alias.Address), customer)
	if err != nil {
		return "", err
	}
	outID := NewMessageID(r.domainOf(alias.Address))
	if subject != nil {
		// Read the rest from the Subject after the leak check, so nothing
		// it removed comes back.
		rest := *subject
		dec := new(mime.WordDecoder)
		if s, err := dec.DecodeHeader(head.Get("Subject")); err == nil {
			if _, _, r2, ok := parseSubjectStart(s); ok {
				rest = r2
			}
		}
		head = cloneHeader(head)
		head.Set("Subject", mime.QEncoding.Encode("utf-8", rest))
	}
	out := Outgoing{
		From:       alias,
		To:         &mail.Address{Address: customer},
		Subject:    head.Get("Subject"),
		Date:       r.now(),
		MessageID:  outID,
		InReplyTo:  inReplyTo,
		References: refs,
	}
	// The record of a sent start lives in the conversation, which
	// ALIASZERO_KEEP_DAYS may prune before the mail's Date leaves the
	// window. This record lasts 30 days, so a resent copy is still caught.
	if held, err := r.heldAfterMaybe(ctx, "start", perCustomer); err != nil {
		return "", err
	} else if held {
		r.log.Info("start may already have arrived, retry later")
		return "", ErrInFlight
	}
	reserve := r.store.Index("replay", "start "+perCustomer)
	if first, err := r.store.FirstTime(ctx, reserve); err != nil {
		return "", err
	} else if !first {
		r.log.Info("duplicate start ignored")
		return Replied, nil
	}
	start, err := r.forCustomer(ctx, alias, customer, &Message{Header: head, Body: body}, wanted, &out, redact.Token(token), "start mail")
	if err != nil {
		_ = r.store.Forget(ctx, reserve)
		return "", err
	}
	envFrom, err := r.envelopeFrom(ctx, token, alias.Address, customer)
	if err != nil {
		_ = r.store.Forget(ctx, reserve)
		return "", err
	}
	if err := r.send.Send(ctx, envFrom, customer, out.Build(start)); err != nil {
		r.markMaybeSent(ctx, "start", perCustomer, err)
		_ = r.store.Forget(ctx, reserve)
		r.failed(ctx, FailedStart, customer, err)
		return "", &sendFailure{kind: FailedStart, cause: err, err: sendFailed("send start", err, true)}
	}
	r.sent(ctx, eventOwnerSent)
	key := dedupe
	if _, _, err := r.store.Lookup(ctx, dedupe); err == nil {
		key = perCustomer // the same mail already went to another customer
	}
	if err := r.store.AddOwnerSent(ctx, token, key, outID); err != nil {
		r.log.Error("start sent but not recorded", "thread", redact.Token(token), "err", redact.Err(err))
	}
	_ = r.store.Touch(ctx, token)
	r.log.Info("started", "thread", redact.Token(token), "alias", alias.Address)
	return Replied, nil
}

// startSent reports whether this start mail already went to customer: the
// mail's own key is recorded in a conversation with this customer, or its
// per-customer key is recorded.
func (r *Relay) startSent(ctx context.Context, key, perCustomer, customer string) (bool, error) {
	tok, _, err := r.store.Lookup(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if t, err := r.store.Thread(ctx, tok); err == nil && sameAddr(t.CustomerAddr, customer) {
		return true, nil
	}
	if _, _, err := r.store.Lookup(ctx, perCustomer); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	return false, nil
}

// customerMadeID reports whether a Message-ID was made under the customer's
// own domain or a subdomain of it.
func customerMadeID(id, customer string) bool {
	at := strings.LastIndexByte(id, '@')
	_, cd, ok := strings.Cut(customer, "@")
	if at < 0 || !ok || cd == "" {
		return false
	}
	dom := strings.ToLower(strings.Trim(id[at+1:], "<>"))
	cd = strings.ToLower(cd)
	return dom == cd || strings.HasSuffix(dom, "."+cd)
}

// ownerMadeID reports whether a Message-ID was made under one of the owner's
// mail domains, so passing it on would name the owner's provider.
func (r *Relay) ownerMadeID(id string) bool {
	at := strings.LastIndexByte(id, '@')
	if at < 0 {
		return false
	}
	dom := strings.ToLower(strings.Trim(id[at+1:], "<>"))
	for _, o := range r.privateAddresses() {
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
			if sameAddr(a.Address, rcpt) && a.Name != "" && !strings.Contains(a.Name, "@") {
				return a.Name
			}
		}
	}
	return ""
}

// cloneHeader copies a header, so a change to the copy leaves the message
// as it arrived.
func cloneHeader(h textproto.MIMEHeader) textproto.MIMEHeader {
	out := make(textproto.MIMEHeader, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}
