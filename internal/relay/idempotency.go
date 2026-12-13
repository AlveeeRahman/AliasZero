package relay

import (
	"errors"
	"net/textproto"
	"strings"
)

type idemResult int

const (
	idemOther idemResult = iota
	idemSent             // the provider already took a message with this key
	idemBusy             // a message with this key is being sent right now
)

// idempotentAnswer reads Resend's idempotency answers from a refused send.
// Resend names them invalid_idempotent_request (the key was used, so the
// earlier send went out) and concurrent_idempotent_requests (the earlier
// send is still running). Its SMTP replies are not documented, so only
// these exact names are matched, and any other refusal is handled as before.
func idempotentAnswer(err error) idemResult {
	var te *textproto.Error
	if !errors.As(err, &te) {
		return idemOther
	}
	switch {
	case strings.Contains(te.Msg, "concurrent_idempotent_requests"):
		return idemBusy
	case strings.Contains(te.Msg, "invalid_idempotent_request"):
		return idemSent
	}
	return idemOther
}
