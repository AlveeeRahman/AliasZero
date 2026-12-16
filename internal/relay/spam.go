package relay

import (
	"context"
	"fmt"
	"net/netip"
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
	// ListRefused says a blocklist refused the scanner's question, so its
	// rules did not count: ListOpenResolver or ListOverLimit.
	ListRefused string
}

// Why a blocklist refused the scanner's question.
const (
	// ListOpenResolver: the scanner asks through a shared public DNS
	// resolver, which Spamhaus's free servers refuse.
	ListOpenResolver = "public-resolver"
	// ListOverLimit: too many questions for the free service.
	ListOverLimit = "over-limit"
)

// SpamEnvelope is what the scanner learns about a mail besides its text.
// IP and Helo are empty unless ALIASZERO_SPAM_SENDER_IP is on and
// Cloudflare's own Received line names the sending server.
type SpamEnvelope struct {
	From, Rcpt string
	IP         netip.Addr
	Helo       string
}

// SpamChecker scores a customer's mail before it is forwarded.
type SpamChecker interface {
	Check(ctx context.Context, env SpamEnvelope, raw []byte) (SpamVerdict, error)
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
func (r *Relay) checkSpam(ctx context.Context, msg *Message, envFrom, rcpt string, raw []byte) (SpamVerdict, error) {
	if r.cfg.Spam == nil {
		return SpamVerdict{}, nil
	}
	env := SpamEnvelope{From: envFrom, Rcpt: rcpt}
	if r.cfg.SpamSenderIP {
		if ip, helo, ok := cloudflareClient(msg); ok {
			env.IP, env.Helo = ip, helo
		} else {
			r.log.Debug("no sending server in Cloudflare's Received line, spam check runs without an IP")
		}
	}
	v, err := r.cfg.Spam.Check(ctx, env, raw)
	if err != nil {
		r.log.Warn("spam check failed, mail forwarded unchecked", "err", redact.Err(err))
		r.sent(ctx, eventSpamFailed)
		return SpamVerdict{}, nil
	}
	if v.ListRefused != "" {
		r.sent(ctx, "spam-list-refused")
		if r.listWarned.CompareAndSwap(false, true) {
			r.log.Warn("Spamhaus refused rspamd's questions, so its lists did not count. Point rspamd at a DNS resolver on this server, or use a free Spamhaus query key", "reason", v.ListRefused)
		}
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

// cloudflareClient reads the sending server's address from the first
// Received field, the trace line Cloudflare's MX writes on top of the mail
// when it takes it over SMTP (RFC 5321 section 4.4: each receiving server
// puts its line at the beginning). Anything a sender wrote sits below it.
// The field must say it was written by mx.cloudflare.net or a host under
// it, and its "from" part must carry an address literal in brackets, such as
// "from mail.example (mail.example [192.0.2.7]) by mx.cloudflare.net". A
// private, loopback or otherwise non-public address is ignored. Like the
// Authentication-Results check, this is only sound for mail that came in
// through Cloudflare Email Routing, which the Worker signature proves.
func cloudflareClient(msg *Message) (netip.Addr, string, bool) {
	vals := msg.Header.Values("Received")
	if len(vals) == 0 {
		return netip.Addr{}, "", false
	}
	f := strings.Fields(strings.ReplaceAll(vals[0], ";", " ; "))
	by, from := -1, -1
	for i, w := range f {
		lw := strings.ToLower(w)
		if lw == ";" {
			break
		}
		if lw == "from" && from < 0 && by < 0 {
			from = i
		}
		if lw == "by" && by < 0 {
			by = i
		}
	}
	if from != 0 || by < 2 || by+1 >= len(f) {
		return netip.Addr{}, "", false
	}
	host := strings.TrimSuffix(strings.ToLower(f[by+1]), ".")
	if host != "mx.cloudflare.net" && !strings.HasSuffix(host, ".mx.cloudflare.net") {
		return netip.Addr{}, "", false
	}
	var ip netip.Addr
	for _, w := range f[from+1 : by] {
		w = strings.Trim(w, "()")
		lit, ok := strings.CutPrefix(w, "[")
		if !ok {
			continue
		}
		lit, ok = strings.CutSuffix(lit, "]")
		if !ok {
			continue
		}
		lit = strings.TrimPrefix(strings.TrimPrefix(lit, "IPv6:"), "ipv6:")
		if a, err := netip.ParseAddr(lit); err == nil {
			ip = a.Unmap()
		}
	}
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return netip.Addr{}, "", false
	}
	helo := f[from+1]
	if strings.HasPrefix(helo, "(") || strings.HasPrefix(helo, "[") || !heloName(helo) {
		helo = ""
	}
	return ip, helo, true
}

// heloName keeps only a plain host name for rspamd's Helo header.
func heloName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}
