package relay

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// maxCc is how many other people a conversation keeps, so a reply goes to
// at most 20 recipients. Many mail servers cap one send at 50 or 100.
const maxCc = 19

// ccHeader names, on a forward, the others the owner's reply will reach.
const ccHeader = "X-AliasZero-Cc"

// member reports whether addr may continue a conversation: its customer, or
// with ReplyCc one of the others the customer wrote to.
func (r *Relay) member(ctx context.Context, token, threadCustomer, addr string) bool {
	if strings.EqualFold(threadCustomer, addr) {
		return true
	}
	if !r.cfg.ReplyCc {
		return false
	}
	ok, err := r.store.InThreadCc(ctx, token, addr)
	if err != nil {
		r.log.Error("look up a conversation's Cc", "err", redact.Err(err))
	}
	return ok
}

// ccCandidates lists the people a customer's mail went to besides the
// support address: the To and Cc addresses that are not ours, not an
// owner's and not in skip. They are kept only when the sender's domain
// passed DMARC, so a forged mail can't make the owner's replies go to
// strangers.
func (r *Relay) ccCandidates(msg *Message, skip ...string) []string {
	if !r.cfg.ReplyCc || !dmarcPassed(msg) {
		return nil
	}
	seen := map[string]bool{}
	for _, s := range skip {
		seen[strings.ToLower(s)] = true
	}
	var out []string
	for _, h := range []string{"To", "Cc"} {
		list, err := mail.ParseAddressList(strings.Join(msg.Header.Values(h), ", "))
		if err != nil {
			continue
		}
		for _, a := range list {
			addr := strings.ToLower(a.Address)
			if seen[addr] || !plainAddress(addr) || r.isOurs(addr) || r.isOwner(addr) {
				continue
			}
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out
}

// multiSender sends one message to several recipients in one transaction.
// smtpout.Relay has it.
type multiSender interface {
	SendTo(ctx context.Context, from string, rcpts []string, raw []byte) (map[string]error, error)
}

// sendAll sends raw to every recipient. The first must be taken, or the send
// fails. The others the provider refuses are returned.
func (r *Relay) sendAll(ctx context.Context, from string, rcpts []string, raw []byte) (map[string]error, error) {
	if len(rcpts) == 0 {
		return nil, errors.New("no recipient")
	}
	if m, ok := r.send.(multiSender); ok {
		return m.SendTo(ctx, from, rcpts, raw)
	}
	if err := r.send.Send(ctx, from, rcpts[0], raw); err != nil {
		return nil, err
	}
	var refused map[string]error
	for _, rc := range rcpts[1:] {
		if err := r.send.Send(ctx, from, rc, raw); err != nil {
			if refused == nil {
				refused = map[string]error{}
			}
			refused[rc] = err
		}
	}
	return refused, nil
}

// sendReply sends an owner's reply to the customer and the people on Cc.
// With BounceAddress each recipient gets a transaction of its own. A relay
// service gets one transaction for all, as always, so its rate limit can't
// refuse the later copies. With ServiceBounces, a reply to one person leaves
// with that person's bounce address, and one to several with the
// conversation's bounce address without a tag, whose reports are passed on
// to the owner and act on no one.
func (r *Relay) sendReply(ctx context.Context, token, alias string, rcpts []string, raw []byte) (map[string]error, error) {
	if r.cfg.BounceAddress {
		return r.sendTagged(ctx, token, alias, rcpts, raw)
	}
	only := ""
	if len(rcpts) == 1 {
		only = rcpts[0]
	}
	from, err := r.envelopeFrom(ctx, token, alias, only)
	if err != nil {
		return nil, err
	}
	return r.sendAll(ctx, from, rcpts, raw)
}

// sendTagged sends raw to each recipient in a transaction of its own, with
// that recipient's own bounce address as the envelope sender, so a later
// delivery report names the one recipient it is about. The first recipient
// is the customer and must be taken. A later one that is refused is returned
// in the map and does not stop the others.
func (r *Relay) sendTagged(ctx context.Context, token, alias string, rcpts []string, raw []byte) (map[string]error, error) {
	if len(rcpts) == 0 {
		return nil, errors.New("no recipient")
	}
	var refused map[string]error
	for i, rc := range rcpts {
		from, err := r.envelopeFrom(ctx, token, alias, rc)
		if err == nil {
			err = r.send.Send(ctx, from, rc, raw)
		}
		if err == nil {
			continue
		}
		if i == 0 {
			return nil, err
		}
		if refused == nil {
			refused = map[string]error{}
		}
		refused[rc] = err
	}
	return refused, nil
}

// replyCc lists the others an owner's reply goes to, leaving out addresses
// that stopped taking mail.
func (r *Relay) replyCc(ctx context.Context, token string) ([]*mail.Address, error) {
	if !r.cfg.ReplyCc {
		return nil, nil
	}
	list, err := r.store.ThreadCc(ctx, token)
	if err != nil {
		return nil, err
	}
	var out []*mail.Address
	for _, a := range list {
		if _, err := r.store.Suppressed(ctx, a); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		out = append(out, &mail.Address{Address: a})
	}
	return out, nil
}

// shownCc is how many of the others a forward's From names before it
// counts the rest.
const shownCc = 3

// alsoTo names, for the forward's From, the others the owner's reply will
// reach, so the owner sees them in the line every mail program shows and not
// only in the X-AliasZero-Cc header.
func alsoTo(others []string) string {
	if len(others) > shownCc {
		return fmt.Sprintf("replies also go to %s and %d more", strings.Join(others[:shownCc], ", "), len(others)-shownCc)
	}
	if len(others) == 1 {
		return "replies also go to " + others[0]
	}
	return "replies also go to " + strings.Join(others[:len(others)-1], ", ") + " and " + others[len(others)-1]
}
