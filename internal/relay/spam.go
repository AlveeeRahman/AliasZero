package relay

import (
	"context"
	"fmt"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
)

// rspamd's actions, from the mildest to the strongest.
const (
	SpamNoAction       = "no action"
	SpamGreylist       = "greylist"
	SpamAddHeader      = "add header"
	SpamRewriteSubject = "rewrite subject"
	SpamSoftReject     = "soft reject"
	SpamReject         = "reject"
)

// SpamVerdict is a spam scanner's answer for one mail.
type SpamVerdict struct {
	Action   string   // one of the Spam actions
	Score    float64  // the mail's score
	Required float64  // the score at which the scanner calls it spam
	Symbols  []string // the rules that added most to the score
}

// SpamChecker scores a customer's mail before it is forwarded.
type SpamChecker interface {
	Check(ctx context.Context, from, rcpt string, raw []byte) (SpamVerdict, error)
}

// SpamPolicy says what happens to mail the scanner calls spam.
type SpamPolicy string

const (
	// SpamLabel forwards it with X-Spam: Yes and "[Spam]" before the
	// Subject, so the owner's mail app can file it. Nothing is lost.
	SpamLabel SpamPolicy = "label"
	// SpamRefuse refuses mail the scanner would reject, so the sender gets
	// a bounce. Milder spam is labelled.
	SpamRefuse SpamPolicy = "reject"
)

const eventSpamFailed = "spam-check-failed"

// checkSpam asks the scanner about a customer's mail. It returns the
// verdict, or a zero verdict when there is no scanner or the check failed:
// a failed check never holds up mail.
func (r *Relay) checkSpam(ctx context.Context, envFrom, rcpt string, raw []byte) (SpamVerdict, error) {
	if r.cfg.Spam == nil {
		return SpamVerdict{}, nil
	}
	v, err := r.cfg.Spam.Check(ctx, envFrom, rcpt, raw)
	if err != nil {
		r.log.Warn("spam check failed, mail forwarded unchecked", "err", redact.Err(err))
		r.sent(ctx, eventSpamFailed)
		return SpamVerdict{}, nil
	}
	if v.Action == SpamReject && r.cfg.SpamPolicy == SpamRefuse {
		r.log.Info("mail refused as spam", "score", fmt.Sprintf("%.2f", v.Score))
		r.sent(ctx, "spam-refused")
		return v, Rejected{"the receiving server's spam filter refused this message"}
	}
	if v.spam() {
		r.sent(ctx, "spam-labelled")
	}
	return v, nil
}

// spam reports whether the verdict calls for a label.
func (v SpamVerdict) spam() bool {
	switch v.Action {
	case SpamAddHeader, SpamRewriteSubject, SpamSoftReject, SpamReject:
		return true
	}
	return false
}

// label marks a forward as spam.
func (v SpamVerdict) label(out *Outgoing) {
	if !v.spam() {
		return
	}
	var syms []string
	for _, s := range v.Symbols {
		if s = cleanSymbol(s); s != "" {
			syms = append(syms, s)
		}
	}
	note := fmt.Sprintf("score %.2f of %.2f, %s", v.Score, v.Required, v.Action)
	if len(syms) > 0 {
		note += ", " + strings.Join(syms, " ")
	}
	out.Extra = append(out.Extra, [2]string{"X-Spam", "Yes"}, [2]string{"X-AliasZero-Spam", note})
	if !strings.HasPrefix(out.Subject, "[Spam]") {
		out.Subject = strings.TrimSpace("[Spam] " + out.Subject)
	}
}

// cleanSymbol keeps a rule name to letters, digits and _, so a scanner's
// answer can't add text to a header.
func cleanSymbol(s string) string {
	if len(s) > 64 {
		return ""
	}
	for _, c := range s {
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
			return ""
		}
	}
	return s
}
