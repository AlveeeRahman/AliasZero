package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/AlveeeRahman/AliasZero/internal/novelty"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/shield"
	"github.com/AlveeeRahman/AliasZero/internal/shield/box"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// ShieldMode says what the mail shield does with customer mail.
type ShieldMode string

const (
	// ShieldOff leaves mail as it came, apart from the addresses an answer
	// would go to, see answerAddresses. It is the default, also for "".
	ShieldOff ShieldMode = "off"
	// ShieldWatch does the same and writes what the shield would have done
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
	eventRoomAlarm     = "scanroom-alarm"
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
// It is forwarded as it came, apart from the addresses an answer would go to.
func original(ctx context.Context) bool {
	v, _ := ctx.Value(originalKey{}).(bool)
	return v
}

// shape is a mail as the novelty check sees it: counts, never words.
type shape struct {
	sender string // blind key
	row    novelty.Row
}

// startFor says where an answer to an address in a customer's mail goes, or
// nil when there are no reply addresses. A mail link would make the owner's
// mail app write from the owner's own address, so it gets the start address.
func (r *Relay) startFor(alias, replyTo *mail.Address) *shield.Start {
	local, _, ok := strings.Cut(alias.Address, "@")
	if !ok || r.cfg.ReplyPrefix == "" {
		return nil
	}
	st := &shield.Start{Prefix: r.cfg.ReplyPrefix, Domain: r.domainOf(alias.Address), As: local, Ours: r.domains()}
	// An invitation's Accept goes to the conversation, like Reply.
	if replyTo != nil {
		st.Reply = replyTo.Address
	}
	return st
}

// answerAddresses changes the addresses an answer would go to and nothing
// else, for a mail the shield does not rebuild. Accept on an invitation and
// a click on a mail link would otherwise write to the customer straight from
// the owner's own mailbox. changed says whether there were any.
func (r *Relay) answerAddresses(st *shield.Start, h textproto.MIMEHeader, body []byte) (_ textproto.MIMEHeader, _ []byte, changed bool) {
	if st == nil {
		return h, body, false
	}
	h, body, n, err := shield.Addresses(h, body, st)
	if err != nil {
		r.log.Error("addresses in a mail not changed, so an answer to an invitation in it would not go through the relay", "why", redact.Err(err))
	}
	return h, body, n > 0
}

// shield returns the content to forward. When the shield is off or only
// watches, or the mail is an original the owner released, only the addresses
// an answer would go to change.
func (r *Relay) shield(ctx context.Context, alias *mail.Address, envFrom string, from, customer *mail.Address, msg *Message, h textproto.MIMEHeader, body, raw []byte, dedupe string, out *Outgoing) (textproto.MIMEHeader, []byte, *shape, error) {
	mode := r.cfg.Shield
	start := r.startFor(alias, out.ReplyTo)
	if mode != ShieldOn && mode != ShieldWatch || original(ctx) {
		h, body, _ = r.answerAddresses(start, h, body)
		return h, body, nil, nil
	}
	opt := shield.Options{KeepRemoteImages: r.cfg.ShieldKeepImages, Start: start}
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
		r.log.Error("mail shield is not working, mail passes unchecked", "why", redact.Err(err))
		r.sent(ctx, eventShieldDown)
		what := "not checked, the cleaner is not working"
		h, body, changed := r.answerAddresses(start, h, body)
		if changed {
			what += ", only addresses were changed"
		}
		out.Extra = append(out.Extra, [2]string{shieldHeader, what})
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
			r.log.Error("ALARM: a mail stopped the cleaner", "why", redact.Err(err), "alias", alias.Address)
			r.sent(ctx, eventShieldAlarm)
		} else {
			r.log.Warn("mail shield could not read a mail", "why", redact.Err(err))
		}
		r.sent(ctx, eventShieldFailed)
		rep.Notes = append(rep.Notes, shield.Note{Action: shield.Withheld, Name: "message", Why: why})
	}
	// The Subject loses invisible characters as the text does. Mail apps
	// show it above the text, and an AI reads it first.
	if v, changed := shield.Header(out.Subject, rep); changed && mode == ShieldOn {
		out.Subject = v
	}
	sh, odd := r.unusual(ctx, from, customer, msg, rep)
	if odd != "" {
		r.sent(ctx, eventUnusual)
		out.Extra = append(out.Extra, [2]string{unusualHeader, odd})
	}
	// Only mail that is plainly ordinary teaches the check what ordinary is,
	// so a stranger can't make attacks look normal by sending many.
	if failed || odd != "" || rep.Lossy() || rep.Active > 0 || !dmarcPassed(msg) {
		sh = nil
	}
	if mode == ShieldWatch {
		what := "watching, nothing was changed; "
		h, body, changed := r.answerAddresses(start, h, body)
		if changed {
			what = "watching, only addresses were changed; "
		}
		out.Extra = append(out.Extra, [2]string{shieldHeader, what + summary(rep)})
		return h, body, sh, nil
	}

	id := ""
	if rep.Lossy() || failed || len(rep.Room) > 0 {
		// The keep folder has a size of its own. When it is full, mail that
		// lost a file waits at the sender's server, which tries again, so
		// nothing harmful passes and nothing is lost. Mail that only lost
		// parts of its text goes on clean, without a kept original.
		if full, err := r.keepFull(ctx, dedupe, from, raw, verifiedSender(msg)); err != nil {
			return nil, nil, nil, err
		} else if full && (failed || len(rep.Withheld()) > 0 || len(rep.Room) > 0) {
			r.noteKeepFull(ctx, alias, from)
			return nil, nil, nil, ErrCleanerBusy
		} else if full {
			out.Extra = append(out.Extra, [2]string{shieldHeader, "over the keep limit, original not kept; " + summary(rep)})
			ch.Set("Mime-Version", "1.0")
			if banner := shieldBanner(rep, "", "", odd); banner != "" {
				ch, cb = shield.WithBanner(banner+"[AliasZero] The original could not be kept, because the space for kept mail is full.\n", "", ch, cb)
			}
			return ch, cb, sh, nil
		}
	}
	out.Extra = append(out.Extra, [2]string{shieldHeader, summary(rep)})
	if rep.Lossy() || failed || len(rep.Room) > 0 {
		// The original is kept first. When that fails the mail waits for the
		// next try, so nothing is ever left out for good.
		if id, err = r.keepOriginal(ctx, alias, envFrom, from, raw, dedupe, verifiedSender(msg)); err != nil {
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
	get := ""
	if id != "" {
		get = r.releaseAddress(ctx, id, r.groupFor(alias.Address).forwardTo, alias)
	}
	if banner := shieldBanner(rep, id, get, odd); banner != "" {
		// The banner goes into the clean copy as it is: the mail is not
		// cleaned a second time.
		if failed {
			ch, cb = shield.Text(banner)
		} else {
			ch, cb = shield.WithBanner(banner, get, ch, cb)
		}
	}
	ch.Set("Mime-Version", "1.0")
	return ch, cb, sh, nil
}

// keepLimit is how much the kept originals may take up together.
var keepLimit int64 = 2 << 30

// keepFull reports that the kept originals take up keepLimit, or those of
// this sender's domain, or of all senders that were not verified, their
// share of it, and logs it once an hour.
func (r *Relay) keepFull(ctx context.Context, dedupe string, from *mail.Address, raw []byte, verified bool) (bool, error) {
	fits, err := r.store.KeepFits(ctx, originalID(dedupe), from.Address, verified, int64(len(raw)), keepLimit)
	if err != nil || fits {
		return false, err
	}
	r.shieldMu.Lock()
	defer r.shieldMu.Unlock()
	if r.now().Sub(r.keepWarned) >= time.Hour {
		r.keepWarned = r.now()
		r.log.Warn("the mail shield's keep folder is full, or one sender's domain used up its share. Mail that lost a file waits at the sender's server", "from", redact.Email(from.Address))
	}
	return true, nil
}

// eventKeepNote counts the notes that tell an owner the keep folder turns
// mail away.
const eventKeepNote = "keep-note"

// noteKeepFull tells the owner, once a day, that mail which lost a file
// waits at its sender's server because there is no room to keep its
// original. Without it the only sign is a log line, and the mail could wait
// until the sender's server gives up.
func (r *Relay) noteKeepFull(ctx context.Context, alias, from *mail.Address) {
	n, err := r.store.CountEvents(ctx, eventKeepNote, "", r.now().Add(-24*time.Hour))
	if err != nil || n > 0 {
		return
	}
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" {
		return
	}
	// Counted before it is sent, so a failing send can't turn every mail
	// that waits into another note.
	if err := r.store.AddEvent(ctx, eventKeepNote, ""); err != nil {
		r.log.Error("count keep folder note", "err", redact.Err(err))
		return
	}
	text := "The mail shield keeps the original of every mail it had to take a file out of, so " +
		"you can get it back. The space for those kept originals is full, or the sender's " +
		"domain has used up its share of it.\n\n" +
		"So a mail to " + alias.Address + " from " + redact.Email(from.Address) + " that lost a file " +
		"in cleaning is not forwarded yet. It is not lost: it waits at the sender's server, " +
		"which tries again for a few days. Mail of other senders that needs no kept original " +
		"still reaches you.\n\n" +
		"Room comes free when kept originals reach 30 days, or when you release or drop them. " +
		"aliaszero held lists them, aliaszero release sends one to you, and aliaszero drop " +
		"deletes one.\n\nYou get this note at most once a day.\n"
	if err := r.send.Send(ctx, alias.Address, owner, r.plainNote(alias, owner, "AliasZero is holding back mail: the space for kept originals is full", text)); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send keep folder note", "err", redact.Err(err))
	}
}

// verifiedSender reports a mail whose From domain passed DMARC with a DKIM
// signature aligned with it, as the edge's Authentication-Results say (RFC
// 7489 section 3.1.1, RFC 8601 section 2.7.1). Only that ties the mail to
// its domain: anyone can write any domain in From, and SPF vouches for the
// envelope sender. Such senders keep a part of the keep folder for
// themselves, see store.KeepFits.
func verifiedSender(msg *Message) bool {
	if !dmarcPassed(msg) {
		return false
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		return false
	}
	fd := asciiDomain(domainOf(from.Address))
	// dmarcPassed read the edge's own header, the topmost one.
	for _, p := range resinfos(strings.ToLower(msg.Header.Values("Authentication-Results")[0]))[1:] {
		v, ok := strings.CutPrefix(strings.TrimSpace(p), "dkim=")
		if f := strings.Fields(v); !ok || len(f) == 0 || f[0] != "pass" {
			continue
		}
		for _, w := range strings.Fields(v)[1:] {
			if d, ok := strings.CutPrefix(w, "header.d="); ok && aligned(asciiDomain(strings.Trim(d, `"`)), fd) {
				return true
			}
			if i, ok := strings.CutPrefix(w, "header.i="); ok {
				if _, d, ok := strings.Cut(strings.Trim(i, `"`), "@"); ok && aligned(asciiDomain(d), fd) {
					return true
				}
			}
		}
	}
	return false
}

// originalID is the key a mail's original is kept under.
func originalID(dedupe string) string { return dedupe + " original" }

func (r *Relay) keepOriginal(ctx context.Context, alias *mail.Address, envFrom string, from *mail.Address, raw []byte, dedupe string, verified bool) (string, error) {
	key := originalID(dedupe)
	id, added, err := r.store.Quarantine(ctx, key, store.Held{Alias: alias.Address, EnvFrom: envFrom, Sender: from.Address, Raw: raw, Reason: reasonShield, Verified: verified})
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

// shieldBanner is the note above a mail. Most mail gets none. A reply to it
// goes to the customer, so it asks for a mail to get, the release address.
func shieldBanner(rep *shield.Report, id, get, odd string) string {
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
		l = append(l, "Take a second look at this mail before you click. It is unlike ordinary mail: "+odd+".")
	}
	if len(l) == 0 {
		return ""
	}
	if id != "" {
		l = append(l, "The original is kept for 30 days.")
		if get != "" {
			l = append(l, "To get it, write to "+get+" from this mailbox. An empty mail is enough.")
		}
		l = append(l, "On the server, run: aliaszero release "+id)
	}
	return "[AliasZero] " + strings.Join(l, "\n") + "\n"
}

// Columns of a shape and what each one means in words. In every column more
// is worse, so a mail is never odd for being plainer than the others. How
// many links a mail has and whether it holds code are left out on purpose:
// ordinary newsletters have more of both than attacks do.
var shapeNames = []string{"links that name one site and open another", "hidden text", "invisible characters",
	"the sender's domain did not vouch for it", "answers go to another domain", "it presses about money or passwords",
	"the sender's domain looks made up", "links to a bare number or a very long chain of names", "the sender uses the name of a company its address does not belong to"}

var pressing = []string{"password", "invoice", "payment", "urgent", "verify", "suspend", "bank", "wire", "gift card", "expire", "immediately", "crypto", "wallet"}

// borrowed are names that fake mail likes to wear. The list only has to hold
// the usual ones: it is one sign of several.
var borrowed = strings.Fields(`paypal amazon microsoft office365 outlook apple icloud netflix google facebook instagram whatsapp telegram
	linkedin dhl fedex usps coinbase binance metamask ledger trezor docusign dropbox adobe norton mcafee ebay spotify americanexpress
	wellsfargo chase citibank hsbc santander mastercard visa irs hmrc godaddy cpanel webmail stripe shopify`)

// wears reports whether a display name holds a company's name that the
// sender's domain does not.
func wears(name, domain string) bool {
	words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	all := strings.Join(words, "")
	for _, b := range borrowed {
		if !strings.Contains(domain, b) && (slices.Contains(words, b) || len(b) > 5 && strings.Contains(all, b)) {
			return true
		}
	}
	return false
}

// madeUp counts what a domain registered by a script has and a name a person
// chose rarely has: great length, many digits, many parts.
func madeUp(domain string) int {
	n, digits := 0, 0
	for _, r := range domain {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	for _, b := range []bool{len(domain) >= 30, digits >= 3, strings.Count(domain, ".") >= 4} {
		if b {
			n++
		}
	}
	return n
}

// shapeRow turns a mail into numbers, in the order of shapeNames.
func shapeRow(from, customer *mail.Address, msg *Message, rep *shield.Report) novelty.Row {
	domain := strings.ToLower(domainOf(from.Address))
	strange := map[string]bool{}
	for _, l := range rep.Links {
		if net.ParseIP(l) != nil || strings.Count(l, ".") >= 4 || strings.Contains("."+l, ".xn--") {
			strange[l] = true
		}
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
	return novelty.Row{float64(rep.Mislinked), float64(rep.Hidden), float64(rep.Invisible),
		yes(!dmarcPassed(msg)), yes(!strings.EqualFold(domainOf(customer.Address), domain)), float64(words),
		float64(madeUp(domain)), float64(len(strange)), yes(wears(from.Name, domain))}
}

// shapeSender is who a mail counts for: a company by its domain, and a person
// at a mailbox provider by their address.
func shapeSender(addr string) string {
	switch d := domainOf(addr); d {
	case "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "icloud.com", "me.com", "aol.com",
		"proton.me", "protonmail.com", "gmx.de", "gmx.net", "web.de", "mail.ru", "yandex.ru", "qq.com", "163.com":
		return addr
	default:
		return d
	}
}

// unusual scores a mail against ordinary mail and returns why it stands out,
// or "".
func (r *Relay) unusual(ctx context.Context, from, customer *mail.Address, msg *Message, rep *shield.Report) (*shape, string) {
	past, err := r.store.Shapes(ctx, novelty.Window)
	if err != nil {
		r.log.Error("read mail shapes", "err", redact.Err(err))
		return nil, ""
	}
	sh := &shape{sender: r.store.CustomerKey(shapeSender(from.Address)), row: shapeRow(from, customer, msg, rep)}
	seen := make([]novelty.Mail, len(past))
	for i, p := range past {
		seen[i] = novelty.Mail{Sender: p.Sender, Row: p.Row}
	}
	p, cols := novelty.Score(seen, sh.row)
	level := r.store.AlarmLevel(ctx, novelty.Alpha)
	odd := novelty.Odd(p, level, cols)
	if err := r.store.SetAlarmLevel(ctx, novelty.Next(level, odd)); err != nil {
		r.log.Error("store the alarm level", "err", redact.Err(err))
	}
	if !odd {
		return sh, ""
	}
	return sh, shapeNames[cols[0]] + ", and " + shapeNames[cols[1]]
}

// learn remembers a forwarded mail's shape.
func (r *Relay) learn(ctx context.Context, sh *shape) {
	if sh == nil {
		return
	}
	// At most a tenth of the window a day, so a burst can't push out what
	// the check knows of ordinary mail.
	if n, err := r.store.ShapesSince(ctx, r.now().Add(-24*time.Hour)); err != nil || n >= novelty.Window/10 {
		return
	}
	if err := r.store.AddShape(ctx, sh.sender, sh.row, novelty.Window, novelty.PerSender, r.now().Add(-365*24*time.Hour)); err != nil {
		r.log.Error("remember mail shape", "err", redact.Err(err))
	}
}
