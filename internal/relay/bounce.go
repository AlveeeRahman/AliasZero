package relay

import (
	"bufio"
	"bytes"
	"context"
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

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// BounceMarker starts the token part of a bounce address. With
// Config.BounceAddress on, an owner's reply or start mail leaves with the
// envelope sender reply+b.<bounce token>@domain (VERP), so a delivery report
// that comes back later names its conversation. The receiving server copies
// the envelope sender into the customer's copy as Return-Path (RFC 5321
// section 4.4), so the bounce token is its own token, not the reply token:
// it opens bounce handling and nothing else. A reply token never contains a
// dot, so a bounce address can't be mistaken for a reply address.
const BounceMarker = "b."

// eventOwnerBounce counts reports passed on to an owner.
const eventOwnerBounce = "owner-bounce"

// ownerBounceDailyLimit caps the reports passed on in 24 hours, so a burst
// of reports can't fill an owner's inbox.
const ownerBounceDailyLimit = 50

// eventReportStop counts customer addresses stopped by delivery reports.
const eventReportStop = "report-stop"

// reportStopDailyLimit caps the addresses delivery reports can stop in 24
// hours across the relay, so even a run of reports that pass every other
// check can't cut off many customers at once.
const reportStopDailyLimit = 20

// reportStopAfter is how long after a first failure report a later one for
// the same address must come before the address is stopped. RFC 3464
// appendix C recommends acting only on "the persistence of delivery failure
// over a period of time", never on a single report, because section 4.1
// notes that "DSNs may be forged as easily as ordinary Internet electronic
// mail". Failures older than store.BounceFailureKeep no longer count.
const reportStopAfter = 24 * time.Hour

// envelopeFrom is the envelope sender of an owner's reply or start mail in
// the conversation token from alias.
func (r *Relay) envelopeFrom(ctx context.Context, token, alias string) (string, error) {
	if !r.cfg.BounceAddress || token == "" {
		return alias, nil
	}
	bounce, err := r.store.BounceToken(ctx, token)
	if err != nil {
		return "", fmt.Errorf("bounce address: %w", err)
	}
	return r.cfg.ReplyPrefix + BounceMarker + bounce + "@" + r.domainOf(alias), nil
}

// bounceThread returns the reply token of the conversation a bounce token
// belongs to, or "" when it belongs to none.
func (r *Relay) bounceThread(ctx context.Context, bounce string) (string, error) {
	t, err := r.store.BounceThread(ctx, bounce)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return t.Token, nil
}

// noteFrom is the envelope sender of a note that passes on a report. With
// bounce addresses on, the relay delivers itself and sends it with the null
// sender, as RFC 3464 asks of reports, so it can never bounce back.
func (r *Relay) noteFrom(alias string) string {
	if r.cfg.BounceAddress {
		return ""
	}
	return alias
}

// recipientStatus is one per-recipient block of a delivery-status report.
// Recipient is Final-Recipient, or Original-Recipient when that is missing,
// and Original is Original-Recipient (RFC 3464 sections 2.3.1 and 2.3.2).
type recipientStatus struct {
	Recipient, Original, Action, Status, Diagnostic string
	// addr is the conversation address the block is about, set once it is
	// matched to one.
	addr string
}

// reportOutcome is what the relay did with a report's failures, for the
// note to the owner.
type reportOutcome struct {
	verified bool     // the report came to the conversation's bounce address
	stopped  []string // addresses stopped by this report
	waiting  []string // addresses with a first failure, not stopped yet
}

// ownerBounce handles a delivery report about an owner's reply or start
// mail. verified is set when it came to the conversation's own bounce
// address, whose token only the receiving side saw, and is unset when it
// came back to the support address and was matched by the Message-ID it
// quotes, which anyone who got the mail can copy.
//
// Only the report's blocks about the conversation's own addresses, the
// customer and the people kept on Cc, are used. Anyone can write a delivery
// report (RFC 3464 section 4.1), so a report never stops an address on its
// own: a verified report only records the failure, and the address is
// stopped when a later verified report says it failed again at least a day
// after the first (RFC 3464 appendix C). The report always goes on to the
// owner, marked as the sending server's claim. Anything else to a bounce
// address is dropped, because no person writes to it.
func (r *Relay) ownerBounce(ctx context.Context, envFrom, token string, msg *Message, raw []byte, verified bool) (Result, error) {
	if !reportSender(envFrom) || !deliveryReport(msg) {
		r.log.Info("mail to a bounce address that is not a delivery report dropped", "sender", senderKind(envFrom))
		return Dropped, nil
	}
	if token == "" {
		r.log.Info("delivery report for an unknown conversation dropped", "sender", senderKind(envFrom))
		return Dropped, nil
	}
	t, err := r.store.Thread(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		r.log.Info("delivery report for an unknown conversation dropped", "sender", senderKind(envFrom))
		return Dropped, nil
	}
	if err != nil {
		return "", err
	}
	alias, err := mail.ParseAddress(t.Alias)
	if err != nil {
		return "", fmt.Errorf("stored alias: %w", err)
	}
	// A report is sent again by a server that got no answer. It is passed
	// on once.
	key := firstID(msg.Header.Get("Message-Id"))
	if key == "" {
		key = rawKey(raw)
	}
	if first, err := r.store.FirstTime(ctx, r.store.Index("bounce", token+" "+key)); err != nil {
		return "", err
	} else if !first {
		return Dropped, nil
	}
	statuses, err := r.threadStatuses(ctx, t, reportStatuses(msg))
	if err != nil {
		return "", err
	}
	if len(statuses) == 0 {
		r.log.Info("delivery report on no address of its conversation dropped", "thread", redact.Token(token))
		return Dropped, nil
	}
	out := reportOutcome{verified: verified}
	done := map[string]bool{}
	for _, s := range statuses {
		if s.Action != "failed" || !strings.HasPrefix(s.Status, "5") || done[s.addr] {
			continue
		}
		done[s.addr] = true
		if !verified {
			continue
		}
		if _, err := r.store.Suppressed(ctx, s.addr); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		first, err := r.store.RecordBounceFailure(ctx, s.addr, r.now())
		if err != nil {
			return "", err
		}
		if r.now().Sub(first) < reportStopAfter {
			out.waiting = append(out.waiting, s.addr)
			continue
		}
		n, err := r.store.CountEvents(ctx, eventReportStop, "", r.now().Add(-24*time.Hour))
		if err != nil {
			return "", err
		}
		if n >= reportStopDailyLimit {
			r.log.Warn("daily limit of addresses stopped by delivery reports reached", "thread", redact.Token(token))
			out.waiting = append(out.waiting, s.addr)
			continue
		}
		if err := r.store.Suppress(ctx, s.addr, store.SuppressBounced); err != nil {
			return "", err
		}
		r.sent(ctx, eventReportStop)
		out.stopped = append(out.stopped, s.addr)
		r.log.Warn("customer address stopped after repeated delivery reports", "thread", redact.Token(token), "status", s.Status)
	}
	r.passReport(ctx, alias, token, statuses, out, raw)
	return Dropped, nil
}

// threadStatuses keeps the report blocks about the conversation's own
// addresses: its customer and the people kept on Cc. A block counts when
// its Final-Recipient or its Original-Recipient is one of them, since a
// receiving server that forwards the mail names the new address in
// Final-Recipient and the one the relay sent to in Original-Recipient. A
// block about any other address, such as an owner's own mailbox or an
// address a forged report names, is left out.
func (r *Relay) threadStatuses(ctx context.Context, t store.Thread, all []recipientStatus) ([]recipientStatus, error) {
	addrs := map[string]bool{strings.ToLower(t.CustomerAddr): true}
	cc, err := r.store.ThreadCc(ctx, t.Token)
	if err != nil {
		return nil, err
	}
	for _, a := range cc {
		addrs[strings.ToLower(a)] = true
	}
	private := group{owners: r.privateAddresses()}
	var out []recipientStatus
	for _, s := range all {
		for _, a := range []string{s.Recipient, s.Original} {
			a = strings.ToLower(a)
			if a != "" && addrs[a] && !private.has(a) {
				s.addr = a
				out = append(out, s)
				break
			}
		}
	}
	return out, nil
}

// reportSender reports whether envFrom is an envelope sender a delivery
// report can come from. RFC 5321 section 4.5.5 says reports use the null
// sender, which arrives empty or as "<>". A mail system in between may put a
// mailer-daemon or postmaster address there instead, so those count too. The
// gate that matters is the bounce address: its token is unguessable and only
// the receiving server saw it.
func reportSender(envFrom string) bool {
	e := strings.ToLower(strings.Trim(strings.TrimSpace(envFrom), "<>"))
	if e == "" {
		return true
	}
	local, domain, ok := strings.Cut(e, "@")
	return ok && domain != "" && (local == "mailer-daemon" || local == "postmaster")
}

// senderKind names the shape of an envelope sender for the log without
// writing the address: empty, "<>", mailer-daemon, postmaster or other.
func senderKind(envFrom string) string {
	e := strings.TrimSpace(envFrom)
	switch {
	case e == "":
		return "empty"
	case e == "<>":
		return "angle"
	}
	local, _, _ := strings.Cut(strings.ToLower(strings.Trim(e, "<>")), "@")
	if local == "mailer-daemon" || local == "postmaster" {
		return local
	}
	return "other"
}

// passReport sends the owner of alias a short note on a report about their
// mail, with the report itself attached. A failed note is only logged.
func (r *Relay) passReport(ctx context.Context, alias *mail.Address, token string, statuses []recipientStatus, out reportOutcome, raw []byte) {
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" {
		return
	}
	n, err := r.store.CountEvents(ctx, eventOwnerBounce, "", r.now().Add(-24*time.Hour))
	if err != nil {
		r.log.Error("count passed reports", "err", redact.Err(err))
		return
	}
	if n >= ownerBounceDailyLimit {
		r.log.Warn("daily limit of passed delivery reports reached", "thread", redact.Token(token))
		return
	}
	failed := false
	for _, s := range statuses {
		failed = failed || s.Action == "failed"
	}
	subject, lead := "Your mail is delayed", "The receiving mail server has not taken your mail yet and is still trying."
	if failed {
		subject, lead = "Your mail was not delivered", "The receiving mail server could not deliver your mail."
	}
	var text strings.Builder
	text.WriteString(lead + " Its report is attached.\n\n")
	for _, s := range statuses {
		fmt.Fprintf(&text, "To: %s\nResult: %s %s\n", s.Recipient, s.Action, s.Status)
		if s.Diagnostic != "" {
			fmt.Fprintf(&text, "Server said: %s\n", s.Diagnostic)
		}
		text.WriteString("\n")
	}
	text.WriteString("This report is what the receiving side says. Delivery reports can be forged, so check it before you act on it.\n")
	if failed && !out.verified {
		text.WriteString("AliasZero did not act on it, because it came back to the support address and not to your reply's own bounce address.\n")
	}
	if len(out.waiting) > 0 {
		fmt.Fprintf(&text, "AliasZero still sends to %s. It stops an address only when a later report says it failed again at least a day after the first.\n",
			strings.Join(out.waiting, ", "))
	}
	if len(out.stopped) > 0 {
		fmt.Fprintf(&text, "AliasZero stopped replies and start mail to %s, which failed again at least a day after an earlier report. "+
			"After fixing the address, `aliaszero unsuppress ADDRESS` allows it again.\n", strings.Join(out.stopped, ", "))
	}
	text.WriteString("\nConversation: " + redact.Token(token) + "\n")
	if err := r.send.Send(ctx, r.noteFrom(alias.Address), owner, r.reportNote(alias, owner, subject, text.String(), raw)); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("pass on delivery report", "err", redact.Err(err))
		return
	}
	r.sent(ctx, eventOwnerBounce)
}

// reportNote is a note from alias to owner with report attached as
// message/rfc822.
func (r *Relay) reportNote(alias *mail.Address, owner, subject, text string, report []byte) []byte {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	th := textproto.MIMEHeader{}
	th.Set("Content-Type", "text/plain; charset=utf-8")
	th.Set("Content-Transfer-Encoding", "quoted-printable")
	tp, _ := w.CreatePart(th)
	qp := quotedprintable.NewWriter(tp)
	_, _ = qp.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	_ = qp.Close()
	rh := textproto.MIMEHeader{}
	rh.Set("Content-Type", "message/rfc822")
	rh.Set("Content-Disposition", "attachment; filename=\"report.eml\"")
	rp, _ := w.CreatePart(rh)
	_, _ = rp.Write(report)
	_ = w.Close()

	out := Outgoing{
		From:      &mail.Address{Name: aliasName(alias), Address: alias.Address},
		To:        &mail.Address{Address: owner},
		Subject:   mime.QEncoding.Encode("utf-8", subject),
		Date:      r.now(),
		MessageID: NewMessageID(r.cfg.Domain),
		Extra:     [][2]string{{"Auto-Submitted", "auto-replied"}},
	}
	head := textproto.MIMEHeader{}
	head.Set("Mime-Version", "1.0")
	head.Set("Content-Type", "multipart/mixed; boundary=\""+w.Boundary()+"\"")
	return out.Build(&Message{Header: head, Body: body.Bytes()})
}

// reportStatuses reads the per-recipient blocks of a multipart/report's
// message/delivery-status part (RFC 3464 section 2.3).
func reportStatuses(msg *Message) []recipientStatus {
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return nil
	}
	mr := multipart.NewReader(bytes.NewReader(msg.Body), params["boundary"])
	for {
		p, err := mr.NextPart()
		if err != nil {
			return nil
		}
		mt, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		if mt != "message/delivery-status" && mt != "message/global-delivery-status" {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(p, 64<<10))
		if err != nil {
			return nil
		}
		return parseStatusFields(data)
	}
}

// parseStatusFields splits a delivery-status body into its per-message
// block and per-recipient blocks and keeps the fields the owner needs.
func parseStatusFields(data []byte) []recipientStatus {
	tr := textproto.NewReader(bufio.NewReader(bytes.NewReader(data)))
	if _, err := tr.ReadMIMEHeader(); err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	var out []recipientStatus
	for i := 0; i < 100; i++ {
		h, err := tr.ReadMIMEHeader()
		if len(h) > 0 {
			orig := clip(typedValue(h.Get("Original-Recipient")), 320)
			rcpt := clip(typedValue(h.Get("Final-Recipient")), 320)
			if rcpt == "" {
				rcpt = orig
			}
			out = append(out, recipientStatus{
				Recipient:  rcpt,
				Original:   orig,
				Action:     strings.ToLower(strings.TrimSpace(h.Get("Action"))),
				Status:     strings.TrimSpace(h.Get("Status")),
				Diagnostic: clip(typedValue(h.Get("Diagnostic-Code")), 300),
			})
		}
		if err != nil {
			break
		}
	}
	return out
}

// typedValue drops the "rfc822;" type in front of a report field.
func typedValue(v string) string {
	if _, rest, ok := strings.Cut(v, ";"); ok {
		v = rest
	}
	return strings.Trim(strings.TrimSpace(v), "<>")
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n]
	}
	return s
}

// reportThread finds the conversation of the owner's mail a delivery report
// quotes, by the Message-ID in its returned headers. Only mail the relay
// sent for an owner counts, never a forward to the owner.
func (r *Relay) reportThread(ctx context.Context, msg *Message) string {
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return ""
	}
	mr := multipart.NewReader(bytes.NewReader(msg.Body), params["boundary"])
	for {
		p, err := mr.NextPart()
		if err != nil {
			return ""
		}
		mt, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		switch mt {
		case "text/rfc822-headers", "message/rfc822", "message/global", "message/global-headers":
		default:
			continue
		}
		h, err := textproto.NewReader(bufio.NewReader(io.LimitReader(p, 256<<10))).ReadMIMEHeader()
		if err != nil && len(h) == 0 {
			return ""
		}
		id := firstID(h.Get("Message-Id"))
		if id == "" {
			return ""
		}
		tok, err := r.store.OwnerSentThread(ctx, id)
		if err != nil {
			return ""
		}
		return tok
	}
}
