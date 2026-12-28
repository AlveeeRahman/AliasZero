package relay

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/novelty"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/shield"
	"github.com/AlveeeRahman/AliasZero/internal/shield/box"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// ShieldMode says what the mail shield does with customer mail.
type ShieldMode string

const (
	// ShieldOff leaves mail as it came. It is the default, also for "".
	ShieldOff ShieldMode = "off"
	// ShieldWatch changes nothing and writes what the shield would have done
	// in the X-AliasZero-Shield header.
	ShieldWatch ShieldMode = "watch"
	// ShieldOn forwards a clean copy at once and keeps the original for 30
	// days when something was left out.
	ShieldOn ShieldMode = "on"
)

const (
	shieldHeader  = "X-AliasZero-Shield"
	unusualHeader = "X-AliasZero-Unusual"

	eventShieldCleaned = "shield-cleaned"
	eventShieldFailed  = "shield-failed"
	eventShieldAlarm   = "shield-alarm"
	eventShieldDown    = "shield-down"
	eventUnusual       = "mail-unusual"

	reasonShield = "shield"

	// watchLimit is how long a mail waits for a shield that only watches.
	watchLimit = 30 * time.Second
)

// Cleaner is shield.Clean, or a box.Box that runs it in a process of its own.
type Cleaner func(context.Context, textproto.MIMEHeader, []byte, shield.Options) (textproto.MIMEHeader, []byte, *shield.Report, error)

// ErrCleanerBusy means the mails in front are still being cleaned. It is
// temporary, so the sender's server tries again.
var ErrCleanerBusy = box.ErrBusy

type originalKey struct{}

// original reports whether ctx carries a kept original the owner asked for.
// It is forwarded as it came.
func original(ctx context.Context) bool {
	v, _ := ctx.Value(originalKey{}).(bool)
	return v
}

// shape is a mail as the novelty check sees it: counts, never words.
type shape struct {
	domain string
	row    novelty.Row
}

// shield returns the content to forward. It changes nothing when the shield
// is off, only watches, or the mail is an original the owner released.
func (r *Relay) shield(ctx context.Context, alias *mail.Address, envFrom string, from, customer *mail.Address, msg *Message, h textproto.MIMEHeader, body, raw []byte, dedupe string, out *Outgoing) (textproto.MIMEHeader, []byte, *shape, error) {
	mode := r.cfg.Shield
	if mode != ShieldOn && mode != ShieldWatch || original(ctx) {
		return h, body, nil, nil
	}
	opt := shield.Options{KeepRemoteImages: r.cfg.ShieldKeepImages}
	// The scan room works from the kept original, so a mail that arrived
	// encrypted to the relay and was opened here never goes there.
	opt.Room = mode == ShieldOn && r.cfg.ScanRoom != "" && len(body) > 0 && len(msg.Body) > 0 && &body[0] == &msg.Body[0]
	cctx := ctx
	if mode == ShieldWatch {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, watchLimit)
		defer cancel()
	}
	ch, cb, rep, err := r.cfg.Clean(cctx, h, body, opt)
	switch {
	case errors.Is(err, box.ErrNotStarted), mode == ShieldWatch && errors.Is(err, box.ErrBusy):
		// The server has a problem, not the mail, so the mail goes on as it
		// came and says so.
		r.log.Error("mail shield is not working, mail passes unchecked", "why", err.Error())
		r.sent(ctx, eventShieldDown)
		out.Extra = append(out.Extra, [2]string{shieldHeader, "not checked, the cleaner is not working"})
		return h, body, nil, nil
	case errors.Is(err, box.ErrBusy):
		return nil, nil, nil, err
	}
	failed := err != nil
	if failed {
		why := "the mail is broken, or was built to confuse mail apps"
		if errors.Is(err, box.ErrStopped) {
			// The alarm: ordinary mail does not break the lock.
			why = "it made the program that reads mail crash or hang. Ordinary mail does not do that, so treat the sender as hostile"
			r.log.Error("ALARM: a mail stopped the cleaner", "why", err.Error(), "alias", alias.Address)
			r.sent(ctx, eventShieldAlarm)
		} else {
			r.log.Warn("mail shield could not read a mail", "why", err.Error())
		}
		r.sent(ctx, eventShieldFailed)
		rep.Notes = append(rep.Notes, shield.Note{Action: shield.Withheld, Name: "message", Why: why})
	}
	sh, odd := r.unusual(ctx, from, customer, msg, raw, rep)
	if odd != "" {
		r.sent(ctx, eventUnusual)
		out.Extra = append(out.Extra, [2]string{unusualHeader, odd})
	}
	if mode == ShieldWatch {
		out.Extra = append(out.Extra, [2]string{shieldHeader, "watching, nothing was changed; " + summary(rep)})
		return h, body, sh, nil
	}
	out.Extra = append(out.Extra, [2]string{shieldHeader, summary(rep)})

	id := ""
	if rep.Lossy() || failed {
		// The original is kept first. When that fails the mail waits for the
		// next try, so nothing is ever left out for good.
		if id, err = r.keepOriginal(ctx, alias, envFrom, from, raw, dedupe); err != nil {
			return nil, nil, nil, fmt.Errorf("keep the original: %w", err)
		}
		if len(rep.Room) > 0 {
			if err := r.store.AddRoomJob(ctx, id); err != nil {
				return nil, nil, nil, err
			}
		}
		r.sent(ctx, eventShieldCleaned)
		r.log.Info("mail cleaned, original kept", "id", id, "alias", alias.Address, "notes", len(rep.Notes))
	}
	if banner := shieldBanner(rep, id, odd); banner != "" {
		opt.Banner = banner
		if failed {
			ch, cb = shield.Text(banner)
		} else if bh, bb, _, err := r.cfg.Clean(ctx, h, body, opt); err == nil {
			ch, cb = bh, bb
		} else {
			// The clean copy is there already, so a second run that fails
			// must not hold it up. The note goes above it as a part.
			ch, cb = shield.Above(banner, ch, cb)
		}
	}
	ch.Set("Mime-Version", "1.0")
	return ch, cb, sh, nil
}

func (r *Relay) keepOriginal(ctx context.Context, alias *mail.Address, envFrom string, from *mail.Address, raw []byte, dedupe string) (string, error) {
	key := dedupe + " original"
	id, added, err := r.store.Quarantine(ctx, key, store.Held{Alias: alias.Address, EnvFrom: envFrom, Sender: from.Address, Raw: raw, Reason: reasonShield})
	if err != nil || added {
		return id, err
	}
	return r.store.QuarantineID(ctx, key) // kept on an earlier try
}

// summary is one header line: counts and fixed words, nothing the sender chose.
func summary(rep *shield.Report) string {
	cleaned, withheld, unchecked := 0, 0, 0
	for _, n := range rep.Notes {
		switch n.Action {
		case shield.Cleaned:
			cleaned++
		case shield.Withheld:
			withheld++
		default:
			unchecked++
		}
	}
	return fmt.Sprintf("cleaned=%d withheld=%d unchecked=%d trackers=%d hidden=%d invisible=%d mislinked=%d ai-orders=%t",
		cleaned, withheld, unchecked, rep.Remote, rep.Hidden, rep.Invisible, rep.Mislinked, rep.AIOrders)
}

// shieldBanner is the note above a mail. Most mail gets none.
func shieldBanner(rep *shield.Report, id, odd string) string {
	var l []string
	for i, n := range rep.Notes {
		if i == 8 {
			l = append(l, "and more")
			break
		}
		verb := map[string]string{shield.Cleaned: "Cleaned", shield.Withheld: "Taken out", shield.Unchecked: "Not checked"}[n.Action]
		if n.Name == "message" {
			l = append(l, verb+": "+n.Why+".")
		} else {
			l = append(l, verb+" "+n.Name+": "+n.Why+".")
		}
	}
	if odd != "" {
		l = append(l, "This mail is unlike the mail you usually get here ("+odd+"). Take a second look before you click.")
	}
	if len(l) == 0 {
		return ""
	}
	if id != "" {
		l = append(l, "The original is kept for 30 days. To get it, run: aliaszero release "+id)
	}
	return "[AliasZero] " + strings.Join(l, "\n") + "\n"
}

// Columns of a shape and what each one means in words.
var shapeNames = []string{"its size", "how many links it has", "how many sites it links to", "its links go to other sites than the sender's", "its attachments", "hidden text",
	"invisible characters", "trackers", "active content", "links that name another site", "the sender's domain did not vouch for it", "answers go to another address",
	"it comes from a domain that never wrote before", "its wording about money or passwords"}

var pressing = []string{"password", "invoice", "payment", "urgent", "verify", "account", "suspend", "bank", "wire", "gift card", "expire", "immediately", "crypto", "wallet"}

// unusual scores a mail against the last ones and returns why it stands out,
// or "" for ordinary mail.
func (r *Relay) unusual(ctx context.Context, from, customer *mail.Address, msg *Message, raw []byte, rep *shield.Report) (*shape, string) {
	_, domain, _ := strings.Cut(strings.ToLower(from.Address), "@")
	key := r.store.CustomerKey(domain)
	past, known, err := r.store.Shapes(ctx, key, novelty.Window)
	if err != nil {
		r.log.Error("read mail shapes", "err", redact.Err(err))
		return nil, ""
	}
	sites, away := map[string]bool{}, 0
	for _, l := range rep.Links {
		if !sites[l] && !strings.HasSuffix("."+l, "."+domain) {
			away++
		}
		sites[l] = true
	}
	low := strings.ToLower(string(msg.Body[:min(len(msg.Body), 200_000)]) + msg.Header.Get("Subject"))
	words := 0
	for _, w := range pressing {
		if strings.Contains(low, w) {
			words++
		}
	}
	yes := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	lg := func(n int) float64 { return math.Log1p(float64(n)) }
	row := novelty.Row{lg(len(raw)), lg(len(rep.Links)), lg(len(sites)), lg(away), lg(rep.Files), lg(rep.Hidden), lg(rep.Invisible), lg(rep.Remote), lg(rep.Active),
		lg(rep.Mislinked), yes(!dmarcPassed(msg)), yes(!strings.EqualFold(from.Address, customer.Address)), yes(!known), lg(words)}
	sh := &shape{domain: key, row: row}
	rows := make([]novelty.Row, len(past))
	for i, p := range past {
		rows[i] = p
	}
	p, col, ok := novelty.Score(rows, row)
	if !ok {
		return sh, ""
	}
	level := r.store.AlarmLevel(ctx, novelty.Alpha)
	odd := p <= level && col >= 0 && col < len(shapeNames)
	if err := r.store.SetAlarmLevel(ctx, novelty.Next(level, odd)); err != nil {
		r.log.Error("store the alarm level", "err", redact.Err(err))
	}
	if !odd {
		return sh, ""
	}
	return sh, shapeNames[col]
}

// learn remembers a forwarded mail's shape.
func (r *Relay) learn(ctx context.Context, sh *shape) {
	if sh == nil {
		return
	}
	if err := r.store.AddShape(ctx, sh.domain, sh.row, novelty.Window, novelty.PerSender, r.now().Add(-365*24*time.Hour)); err != nil {
		r.log.Error("remember mail shape", "err", redact.Err(err))
	}
}
