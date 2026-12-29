package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// ConfirmMarker begins the part of a confirm address after the reply
// prefix. A held start mail is sent when the owner answers the note about
// it, which comes from
//
//	reply+ok.<token>@example.com
//
// A reply token never contains a dot, and a start address starts with
// StartMarker, so neither can be mistaken for a confirm address.
const ConfirmMarker = "ok."

// Values of Config.OutlookStart.
const (
	OutlookConfirm = "confirm"
	OutlookRefuse  = "refuse"
)

// ConfirmTTL is how long a held start waits for the owner's confirmation.
const ConfirmTTL = 24 * time.Hour

// newConfirmToken is 128 random bits in lower-case base32.
func newConfirmToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return tokenEnc.EncodeToString(b)
}

func (r *Relay) confirmAddress(token string) string {
	return r.cfg.ReplyPrefix + ConfirmMarker + token + "@" + r.cfg.Domain
}

// holdStart keeps an owner's start mail whose signature does not cover To
// and asks the owner, at the address that wrote it, to confirm it. The
// signature proves the owner wrote the mail, not that the owner sent it to
// this start address: anyone holding a recent mail of the owner's could
// send it here. Only the owner's mailbox gets the note, so only the owner
// can confirm it.
func (r *Relay) holdStart(ctx context.Context, alias *mail.Address, rcpt, customer, owner, ownerID string, msg *Message, raw []byte) (Result, error) {
	if r.cfg.OutlookStart == OutlookRefuse {
		r.log.Warn("start with an unsigned To refused by ALIASZERO_OUTLOOK_START")
		return "", Rejected{"your mail provider does not sign the To header, so a start address can't tell that you sent this mail to it, and this relay is set to refuse such mail (ALIASZERO_OUTLOOK_START=refuse)"}
	}
	if ownerID == "" {
		return "", Rejected{"the mail has no Message-ID, so it can't be held for your confirmation"}
	}
	// One held start per mail. A mail that was already held for another
	// start address is refused, so a copy of one mail can't fill the
	// owner's inbox with notes.
	reserve := r.store.Index("replay", "start-unsigned "+ownerID)
	if first, err := r.store.FirstTime(ctx, reserve); err != nil {
		return "", err
	} else if !first {
		if h, err := r.store.HeldForMail(ctx, ownerID); err == nil && sameAddr(h.Customer, customer) {
			r.log.Info("held start delivered again")
			return Replied, nil
		}
		r.log.Warn("unsigned start already used for another address refused")
		return "", Rejected{"this mail was already used for another start address. Your mail provider does not sign the To header, so one mail can start only one conversation. Write a separate mail for each person"}
	}
	release := func() { _ = r.store.Forget(ctx, reserve) }
	if r.cfg.ConfirmDailyLimit > 0 {
		n, err := r.store.CountEvents(ctx, eventConfirmNote, "", r.now().Add(-24*time.Hour))
		if err != nil {
			release()
			return "", err
		}
		if n >= r.cfg.ConfirmDailyLimit {
			release()
			// Temporary, like the daily sending limit: the owner's provider
			// keeps the start and tries again, so it goes out once the count
			// for the last 24 hours drops, instead of bouncing for good.
			r.log.Warn("daily limit of confirmation notes reached", "limit", r.cfg.ConfirmDailyLimit)
			return "", fmt.Errorf("confirmation notes: %w", ErrQuota)
		}
	}
	token := newConfirmToken()
	now := r.now()
	h := store.HeldStart{Token: token, MailID: ownerID, Owner: owner, Customer: customer, Rcpt: rcpt, Raw: raw,
		CreatedAt: now, ExpiresAt: now.Add(ConfirmTTL)}
	if err := r.store.Hold(ctx, h); err != nil {
		release()
		return "", err
	}
	if err := r.send.Send(ctx, alias.Address, owner, r.confirmNote(alias, token, owner, customer, rcpt, msg)); err != nil {
		_ = r.store.DropHeld(ctx, token)
		release()
		r.failed(ctx, FailedNote, owner, err)
		return "", sendFailed("send confirmation note", err, true)
	}
	r.sent(ctx, eventConfirmNote)
	r.log.Info("start held for the owner's confirmation", "alias", alias.Address)
	return Replied, nil
}

// confirmNote is the mail that asks the owner to confirm a held start.
func (r *Relay) confirmNote(alias *mail.Address, token, owner, customer, rcpt string, msg *Message) []byte {
	subject := msg.Header.Get("Subject")
	if dec, err := new(mime.WordDecoder).DecodeHeader(subject); err == nil {
		subject = dec
	}
	subject = strings.Join(strings.Fields(subject), " ")
	var b strings.Builder
	b.WriteString("AliasZero got a mail from you at the start address\n" + rcpt + "\n\n")
	b.WriteString("To: " + customer + "\n")
	b.WriteString("Subject: " + subject + "\n")
	parts := 0
	if p := textPreview(msg.Header, msg.Body, 0, &parts); p != "" {
		b.WriteString("\n" + p + "\n")
	}
	b.WriteString("\nIt is held, not sent. Your mail provider does not sign the To header, " +
		"so AliasZero can't tell whether you sent this mail to this address " +
		"or someone sent an older mail of yours here.\n\n")
	b.WriteString("To send it, reply to this mail within 24 hours. What you write in the reply " +
		"is not sent. Your held mail goes out as it is.\n\n")
	b.WriteString("If you didn't just write to this person, ignore this. " +
		"Someone may be reusing a mail of yours.\n")

	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	_, _ = qp.Write([]byte(strings.ReplaceAll(b.String(), "\n", "\r\n")))
	_ = qp.Close()

	name := aliasName(alias) + " confirmation"
	out := Outgoing{
		From:      &mail.Address{Name: name, Address: r.confirmAddress(token)},
		To:        &mail.Address{Address: owner},
		ReplyTo:   &mail.Address{Name: name, Address: r.confirmAddress(token)},
		Subject:   mime.QEncoding.Encode("utf-8", "Confirm: send your mail to "+customer+"?"),
		Date:      r.now(),
		MessageID: NewMessageID(r.cfg.Domain),
		// RFC 3834: an out-of-office reply to this note must not confirm it.
		Extra: [][2]string{{"Auto-Submitted", "auto-generated"}},
	}
	head := textproto.MIMEHeader{}
	head.Set("Mime-Version", "1.0")
	head.Set("Content-Type", "text/plain; charset=utf-8")
	head.Set("Content-Transfer-Encoding", "quoted-printable")
	return out.Build(&Message{Header: head, Body: body.Bytes()})
}

// maxPreview caps the text of the held mail shown in the note.
const maxPreview = 400

// textPreview is the start of the first plain text part of a mail, for the
// note. It is "" when there is no plain text part in UTF-8 or ASCII among
// the first MaxParts parts. parts counts the parts read.
func textPreview(h textproto.MIMEHeader, body []byte, depth int, parts *int) string {
	ct := h.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return ""
	}
	switch {
	case strings.HasPrefix(mt, "multipart/") && depth < 5:
		mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err != nil {
				return ""
			}
			if *parts++; *parts > MaxParts {
				return ""
			}
			b, err := io.ReadAll(io.LimitReader(p, 1<<20))
			if err != nil {
				return ""
			}
			if s := textPreview(textproto.MIMEHeader(p.Header), b, depth+1, parts); s != "" {
				return s
			}
		}
	case mt == "text/plain":
		if cs := strings.ToLower(params["charset"]); cs != "" && cs != "utf-8" && cs != "us-ascii" {
			return ""
		}
		dec, ok := decode(h.Get("Content-Transfer-Encoding"), body)
		if !ok || !utf8.Valid(dec) {
			return ""
		}
		var lines []string
		n := 0
		for _, l := range strings.Split(strings.ReplaceAll(string(dec), "\r\n", "\n"), "\n") {
			l = strings.TrimSpace(l)
			if l == "" {
				continue
			}
			if n+len(l) > maxPreview {
				break
			}
			lines = append(lines, "> "+l)
			n += len(l)
			if len(lines) == 6 {
				break
			}
		}
		return strings.Join(lines, "\n")
	}
	return ""
}

// ownerConfirm sends a held start when the owner answers its note. The
// answer must pass the same owner checks as a reply, come from the address
// that wrote the held mail, and arrive within ConfirmTTL. A held start is
// sent once: a second answer, or a copy of the first sent again, is refused.
func (r *Relay) ownerConfirm(ctx context.Context, rcpt, token string, msg *Message, raw []byte) (Result, error) {
	if _, err := r.checkOwnerMail(ctx, msg, raw, rcpt, "confirm", r.allOwners()); errors.Is(err, errAutomatic) {
		return Dropped, nil
	} else if err != nil {
		return "", err
	}
	h, err := r.store.Held(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		r.log.Warn("confirmation refused, unknown or expired")
		return "", Rejected{"unknown or expired confirmation"}
	}
	if err != nil {
		return "", err
	}
	from, _ := mail.ParseAddress(msg.Header.Get("From")) // checked by checkOwnerMail
	if !sameAddr(from.Address, h.Owner) {
		r.log.Warn("confirmation from another owner address refused")
		return "", Rejected{"only the mailbox that wrote the held mail can confirm it"}
	}
	confirmID := firstID(msg.Header.Get("Message-Id"))
	if confirmID == "" {
		confirmID = rawKey(raw)
	}
	switch h.Status {
	case store.HeldSent:
		if h.ConfirmKey == r.store.ConfirmKey(confirmID) {
			r.log.Info("duplicate confirmation ignored")
			return Replied, nil
		}
		return "", Rejected{"this mail was already confirmed and sent"}
	case store.HeldSending:
		if h.ConfirmKey == r.store.ConfirmKey(confirmID) {
			return "", ErrInFlight
		}
		return "", Rejected{"this mail was already confirmed and is being sent"}
	}
	if !r.now().Before(h.ExpiresAt) {
		return "", Rejected{"this confirmation expired, write the mail again"}
	}
	if ok, err := r.store.ClaimHeld(ctx, token, confirmID, r.now()); err != nil {
		return "", err
	} else if !ok {
		return "", Rejected{"this mail was already confirmed"}
	}
	held, err := Parse(h.Raw)
	if len(h.Raw) == 0 || err != nil {
		_ = r.store.DropHeld(ctx, token)
		return "", Rejected{"the held mail can't be read"}
	}
	held, wanted, err := r.openStart(held)
	if err != nil {
		_ = r.store.DropHeld(ctx, token) // it can never go out
		return "", err
	}
	dedupe := firstID(held.Header.Get("Message-Id"))
	if dedupe == "" {
		dedupe = rawKey(h.Raw)
	}
	// The held start goes out as the address its writer answers for now.
	alias := r.aliasFor(h.Owner, r.domainOf(h.Rcpt))
	if alias == nil {
		_ = r.store.DropHeld(ctx, token)
		return "", Rejected{"no support address is set up for your mailbox"}
	}
	name, subject := startName(held, h.Rcpt), (*string)(nil)
	// A held Subject start goes out as the address it was written to, with
	// the person's address taken off the Subject.
	if a := r.subjectStartAlias(h.Rcpt); a != nil && r.groupFor(a.Address).has(h.Owner) {
		if addr, n, rest, ok := parseSubjectStart(decodedSubject(held)); ok && sameAddr(addr, h.Customer) {
			alias, name, subject = a, n, &rest
		}
	}
	res, err := r.sendStart(ctx, alias, h.Customer, name, subject, dedupe, held, wanted)
	hkey := heldSafeKey(h.Rcpt, dedupe)
	if err != nil {
		// A safe copy keeps the held mail itself, which a refusal deletes
		// below, not the owner's answer to the confirmation note.
		var sf *sendFailure
		if errors.As(err, &sf) {
			sf.held = &heldCopy{from: h.Owner, rcpt: h.Rcpt, key: hkey, raw: h.Raw}
		}
		var rej Rejected
		if errors.As(err, &rej) {
			_ = r.store.DropHeld(ctx, token) // it can never go out
		} else {
			_ = r.store.SetHeldStatus(ctx, token, store.HeldPending)
		}
		return "", err
	}
	if err := r.store.SetHeldStatus(ctx, token, store.HeldSent); err != nil {
		r.log.Error("held start sent but not marked", "err", redact.Err(err))
	}
	r.safeDelivered(ctx, hkey)
	r.log.Info("held start confirmed")
	return res, nil
}
