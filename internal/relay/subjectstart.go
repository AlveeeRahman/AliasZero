package relay

import (
	"context"
	"errors"
	"mime"
	"net/mail"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
)

// A Subject start lets the owner write first without building a start
// address. The owner writes to the support address itself, or to
// reply+new.<local>@ for it, and puts the person's address and a colon at the
// front of the Subject:
//
//	To:      founder@example.com
//	Subject: jane@customer.example: Your listing is live
//
// AliasZero sends it to jane@customer.example from founder@example.com with
// the Subject "Your listing is live". Every provider's DKIM signature covers
// Subject, Outlook's included, so a captured copy can't be aimed at another
// person. Outlook does not sign To, so its Subject start waits for the
// owner's confirm (holdStart).

// maxSubjectAddress bounds the part of a Subject read as an address.
const maxSubjectAddress = 320

// parseSubjectStart reads the person a Subject start names: an address, or a
// name and an address in angle brackets, then a colon. It returns the address
// in lower case, the name, and the Subject that is left, without the space
// after the colon. ok is false when the Subject does not start that way.
func parseSubjectStart(subject string) (addr, name, rest string, ok bool) {
	s := strings.TrimLeft(subject, " \t")
	limit := len(s)
	if limit > maxSubjectAddress {
		limit = maxSubjectAddress
	}
	for i := 0; i < limit; i++ {
		if s[i] != ':' {
			continue
		}
		head := strings.TrimSpace(s[:i])
		if !strings.Contains(head, "@") {
			continue
		}
		a, err := mail.ParseAddress(head)
		if err != nil {
			continue
		}
		_, dom, _ := strings.Cut(a.Address, "@")
		if !plainAddress(a.Address) || !strings.Contains(dom, ".") || strings.HasSuffix(dom, ".") {
			return "", "", "", false
		}
		if a.Name != "" && strings.Contains(a.Name, "@") {
			a.Name = ""
		}
		return strings.ToLower(a.Address), a.Name, strings.TrimLeft(s[i+1:], " \t"), true
	}
	return "", "", "", false
}

// decodedSubject is the Subject with RFC 2047 words decoded. A Subject that
// does not decode is used as it is.
func decodedSubject(msg *Message) string {
	raw := msg.Header.Get("Subject")
	dec := new(mime.WordDecoder)
	if s, err := dec.DecodeHeader(raw); err == nil {
		return s
	}
	return raw
}

// subjectStartFor reports whether mail to the support address alias may be
// a Subject start: its Subject begins with an address and a colon. Whether
// it comes from an owner mailbox is decided by subjectStart; mail that
// fails there, or has any other Subject, is ordinary support mail.
func (r *Relay) subjectStartFor(msg *Message) bool {
	froms := msg.Header.Values("From")
	if len(froms) != 1 {
		return false
	}
	// Whoever the From is, a Subject start goes through the owner checks,
	// which do the same work for every sender. Only mail that passes them
	// is treated as one, see subjectStart.
	if _, err := mail.ParseAddress(froms[0]); err != nil {
		return false
	}
	_, _, _, ok := parseSubjectStart(r.startSubject(msg))
	return ok
}

// startSubject is the decoded Subject of a mail to a support address. A
// mail app that encrypts the Subject shows "..." outside and keeps the real
// one inside; for mail encrypted to the relay key that one is read.
func (r *Relay) startSubject(msg *Message) string {
	s := decodedSubject(msg)
	if r.cfg.PGP == nil || !hiddenSubject(msg.Header.Get("Subject")) || !pgp.Encrypted(content(msg.Header), msg.Body) {
		return s
	}
	if o, err := r.cfg.PGP.Open(content(msg.Header), msg.Body); err == nil && o != nil && o.Subject != "" {
		if d, err := new(mime.WordDecoder).DecodeHeader(o.Subject); err == nil {
			return d
		}
		return o.Subject
	}
	return s
}

// errNotOwnerStart tells handle that a Subject start did not pass the owner
// checks, so it goes on as ordinary customer mail.
var errNotOwnerStart = errors.New("subject start not from a proven owner")

// subjectStart sends a Subject start written to rcpt to the person its Subject
// names, from alias.
func (r *Relay) subjectStart(ctx context.Context, alias *mail.Address, rcpt string, msg *Message, raw []byte) (Result, error) {
	// The sender is checked first, so only the owner learns more than that
	// the mail was refused.
	g := r.groupFor(alias.Address)
	chk, err := r.checkOwnerMail(ctx, msg, raw, rcpt, "subject start", r.allOwners())
	var rej Rejected
	if errors.Is(err, errAutomatic) {
		return Dropped, nil
	} else if errors.As(err, &rej) {
		// Mail not proven to be the owner's is handled as a stranger's mail,
		// so a forged owner From gets the stranger's answer.
		return "", errNotOwnerStart
	} else if err != nil {
		return "", err
	}
	from, _ := mail.ParseAddress(msg.Header.Get("From")) // checked by checkOwnerMail
	owner := strings.ToLower(from.Address)
	if !g.has(owner) {
		return "", Rejected{"your mailbox does not answer for " + alias.Address + ", so it can't write as it"}
	}
	// A start encrypted to the relay key is opened here, and one the relay
	// can't open is refused here, before anything is held or sent.
	msg, wanted, err := r.openStart(msg)
	if err != nil {
		return "", err
	}
	// The signed Subject is what ties the mail to the person. Without it a
	// captured copy could be sent to anyone.
	if r.cfg.RequireDKIM && !chk.subjectSigned {
		r.log.Warn("subject start without a signed Subject refused")
		return "", Rejected{"your mail provider's DKIM signature does not cover the Subject, so a Subject start can't be tied to the person it names. Use a start address instead"}
	}
	customer, name, rest, ok := parseSubjectStart(decodedSubject(msg))
	if !ok {
		return "", Rejected{"put the person's address and a colon at the front of the Subject, for example: jane@example.org: Your listing is live"}
	}
	if r.isOurs(customer) || r.isOwner(customer) {
		return "", Rejected{"a start can't name the support domain or your own mailbox"}
	}
	// The person gets the mail from the support address only. Named in To
	// or Cc as well, they already have a copy from the owner's own address.
	if r.addressedTo(msg, customer) {
		return "", Rejected{"send a Subject start to the support address only. " + customer + " is also in To or Cc, so they got a copy from your own mailbox"}
	}
	ownerID := firstID(msg.Header.Get("Message-Id"))
	dedupe := ownerID
	if dedupe == "" {
		dedupe = rawKey(raw)
	}
	if dup, err := r.startSent(ctx, dedupe, dedupe+" "+customer, customer); err != nil {
		return "", err
	} else if dup {
		r.log.Info("duplicate start ignored")
		return Replied, nil
	}
	// Outlook does not sign To, and ALIASZERO_ALLOW_UNSIGNED_TO lets other
	// such providers through. The signed Subject names the person, but not
	// that the owner sent the mail here: a captured mail to a colleague whose
	// Subject starts with an address could have its To moved to the support
	// address. So every start with an unsigned To waits for the owner's
	// confirm, the rule start addresses already follow (holdStart).
	if !chk.toSigned {
		return r.holdStart(ctx, alias, rcpt, customer, owner, ownerID, msg, raw)
	}
	r.log.Info("subject start", "alias", alias.Address, "to", redact.Email(customer))
	return r.sendStart(ctx, alias, customer, name, &rest, dedupe, msg, wanted)
}

// addressedTo reports whether addr is in the mail's To or Cc.
func (r *Relay) addressedTo(msg *Message, addr string) bool {
	for _, k := range []string{"To", "Cc"} {
		for _, v := range msg.Header.Values(k) {
			list, err := mail.ParseAddressList(v)
			if err != nil {
				if strings.Contains(strings.ToLower(v), addr) {
					return true
				}
				continue
			}
			for _, a := range list {
				if strings.EqualFold(a.Address, addr) {
					return true
				}
			}
		}
	}
	return false
}

// subjectStartAlias is the support address a Subject start written to rcpt
// goes out as: rcpt itself, or the one reply+new.<local>@ names. Nil when
// rcpt is a coded start address or anything else.
func (r *Relay) subjectStartAlias(rcpt string) *mail.Address {
	for _, a := range r.aliases() {
		if strings.EqualFold(a.Address, rcpt) {
			return a
		}
	}
	local, dom, ok := strings.Cut(strings.ToLower(rcpt), "@")
	if !ok || !r.ourDomain(dom) {
		return nil
	}
	spec, ok := strings.CutPrefix(local, strings.ToLower(r.cfg.ReplyPrefix)+StartMarker)
	if !ok || strings.Contains(spec, "=") {
		return nil
	}
	return r.aliasByLocal(spec, dom)
}
