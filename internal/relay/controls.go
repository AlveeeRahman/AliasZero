package relay

import (
	"context"
	"errors"
	"net/mail"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

const (
	eventAliasDisabled = "alias-disabled"
	eventAliasPaused   = "alias-paused"
	eventBlocked       = "sender-blocked"
)

// aliasDisabled refuses mail to a support address the owner turned off. The
// sender's server sends them a bounce, so they know the address is gone.
func (r *Relay) aliasDisabled(ctx context.Context, alias *mail.Address) error {
	state, err := r.store.AliasState(ctx, alias.Address)
	if err != nil {
		return err
	}
	if state != store.AliasDisabled {
		return nil
	}
	r.log.Info("mail to a disabled address refused", "alias", alias.Address)
	r.sent(ctx, eventAliasDisabled)
	return Rejected{"this address no longer takes mail"}
}

// senderBlocked drops mail from a sender the owner blocked, by address or by
// domain. Nothing goes back to the sender, so a blocked sender learns nothing.
// Mail the owner released is not checked again.
func (r *Relay) senderBlocked(ctx context.Context, alias *mail.Address, addrs ...string) (bool, error) {
	if released(ctx) {
		return false, nil
	}
	hit, err := r.store.IsBlocked(ctx, addrs...)
	if err != nil || !hit {
		return false, err
	}
	r.log.Info("mail from a blocked sender dropped", "alias", alias.Address, "from", redact.Email(addrs[0]))
	r.sent(ctx, eventBlocked)
	return true, nil
}

// aliasPaused holds mail to a paused support address in the quarantine, where
// the owner can release or drop it. No note is sent: the owner paused it.
func (r *Relay) aliasPaused(ctx context.Context, alias *mail.Address, envFrom string, from *mail.Address, raw []byte, dedupe string) (Result, error) {
	if released(ctx) {
		return "", nil
	}
	state, err := r.store.AliasState(ctx, alias.Address)
	if err != nil || state != store.AliasPaused {
		return "", err
	}
	id, added, err := r.store.Quarantine(ctx, dedupe, store.Held{
		Alias: alias.Address, EnvFrom: envFrom, Sender: from.Address, Raw: raw, Reason: store.AliasPaused,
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
	r.log.Info("mail held, the address is paused", "id", id, "alias", alias.Address)
	r.sent(ctx, eventAliasPaused)
	return Held, nil
}
