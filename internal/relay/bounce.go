package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// BounceMarker starts the token part of a bounce address. With
// Config.BounceAddress or Config.ServiceBounces on,
// an owner's reply or start mail leaves with the envelope sender
// reply+b.<bounce token>.<recipient tag>@domain, one
// transaction per recipient (VERP, as Mailman does for its members), so a
// delivery report that comes back later names its conversation and the one
// recipient that copy went to. The receiving server copies
// the envelope sender into the customer's copy as Return-Path (RFC 5321
// section 4.4), so the bounce token is its own token, not the reply token:
// it opens bounce handling and nothing else. A reply token never contains a
// dot, so a bounce address can't be mistaken for a reply address.
const BounceMarker = "b."

// eventOwnerBounce counts reports passed on to an owner.
const eventOwnerBounce = "owner-bounce"

// eventOwnerNews counts the other mail from a mail system passed on to an
// owner, such as automatic answers. It has a limit of its own, so a day of
// those can't keep a bounce from the owner.
const eventOwnerNews = "owner-news"

// eventOwnMailbox counts the recorded reports that a mail to an owner's own
// mailbox was not delivered.
const eventOwnMailbox = "own-mailbox-report"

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

// bounceTagLen is the length of the recipient tag in a bounce address: 40
// bits in lower-case base32. It keeps the local part at 37 characters with
// the default prefix, inside the 64 RFC 5321 section 4.5.3.1.1 allows.
const bounceTagLen = 8

// envelopeFrom is the envelope sender of an owner's reply or start mail in
// the conversation token from alias, for the copy that goes to rcpt. An empty
// rcpt leaves out the recipient tag, for one transaction to several people.
func (r *Relay) envelopeFrom(ctx context.Context, token, alias, rcpt string) (string, error) {
	if !r.cfg.BounceAddress && !r.cfg.ServiceBounces || token == "" {
		return alias, nil
	}
	bounce, err := r.store.BounceToken(ctx, token)
	if err != nil {
		return "", fmt.Errorf("bounce address: %w", err)
	}
	local := r.cfg.ReplyPrefix + BounceMarker + bounce
	// RFC 5321 section 4.5.3.1.1 allows 64 octets before the @. A long reply
	// prefix may leave no room for the tag, and the address works without it.
	if tag := "." + r.bounceTag(bounce, rcpt); rcpt != "" && len(local)+len(tag) <= 64 {
		local += tag
	}
	return local + "@" + r.domainOf(alias), nil
}

// bounceTag names one recipient inside a bounce address. It is derived from
// the bounce token and the address with the data key, so the customer, who
// sees their own tag as Return-Path, can't work out the tag of anyone on Cc,
// and a report sent to their bounce address can't act on someone else.
func (r *Relay) bounceTag(bounce, rcpt string) string {
	return r.store.Index("bounce-rcpt", strings.ToLower(bounce)+" "+strings.ToLower(rcpt))[:bounceTagLen]
}

// bounceRecipient returns the conversation address a recipient tag was made
// for, or "" when it matches none of them.
func (r *Relay) bounceRecipient(ctx context.Context, t store.Thread, bounce, tag string) (string, error) {
	addrs := []string{t.CustomerAddr}
	cc, err := r.store.ThreadCc(ctx, t.Token)
	if err != nil {
		return "", err
	}
	addrs = append(addrs, cc...)
	for _, a := range addrs {
		if subtle.ConstantTimeCompare([]byte(r.bounceTag(bounce, a)), []byte(strings.ToLower(tag))) == 1 {
			return strings.ToLower(a), nil
		}
	}
	return "", nil
}

// bounceTo handles mail to a bounce address, local part b.<bounce>.<tag>
// after the reply prefix. A report acts only on the recipient its tag was
// made for. One to an address without a tag, or with a tag that matches no
// one in the conversation, is still passed on to the owner but acts on no
// one.
//
// A relay service (ServiceBounces) also mails complaints and automatic
// answers to the envelope sender it was handed. Those that a person's mail
// could look like are handled as the mail to the support address they would
// be without a bounce address. The rest come from a mail system, which the
// support address drops because it can't tell what they are about. Here the
// address says it, so the owner gets them in a note.
func (r *Relay) bounceTo(ctx context.Context, envFrom, spec string, msg *Message, raw []byte) (Result, error) {
	bounce, tag, _ := strings.Cut(spec, ".")
	t, err := r.store.BounceThread(ctx, bounce)
	if errors.Is(err, store.ErrNotFound) {
		return r.ownerBounce(ctx, envFrom, "", "", msg, raw)
	}
	if err != nil {
		return "", err
	}
	if r.cfg.ServiceBounces && !deliveryReport(msg) && !fromMailSystem(envFrom, msg) {
		for _, a := range r.aliases() {
			if sameAddr(a.Address, aliasAddress(t.Alias)) {
				return r.customerMail(ctx, a, envFrom, msg, raw)
			}
		}
		r.log.Info("mail to a bounce address of a removed support address dropped", "sender", senderKind(envFrom))
		return Dropped, nil
	}
	rcpt := ""
	if tag != "" {
		if rcpt, err = r.bounceRecipient(ctx, t, bounce, tag); err != nil {
			return "", err
		}
	}
	return r.ownerBounce(ctx, envFrom, t.Token, rcpt, msg, raw)
}

// fromMailSystem reports whether mail comes from a mail server and not from
// a person: its envelope sender is empty, or that or its From is a
// mailer-daemon or postmaster address.
func fromMailSystem(envFrom string, msg *Message) bool {
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	return reportSender(envFrom) || err == nil && reportSender(from.Address)
}

// warnOwnMailbox logs a delivery report that says mail to an owner's own
// mailbox was not delivered. The report is dropped, since a note would go to that
// same mailbox, so the log and aliaszero failures are where it shows.
func (r *Relay) warnOwnMailbox(ctx context.Context, msg *Message) {
	private := group{owners: r.privateAddresses()}
	for _, s := range reportStatuses(msg) {
		if s.Action == "failed" && (private.has(s.Recipient) || private.has(s.Original)) {
			status := ""
			if enhancedStatus(s.Status) {
				status = s.Status
			}
			r.log.Warn("a delivery report says a mail to your own mailbox was not delivered. If the service that sends your mail keeps a suppression list, check that your mailbox is not on it", "status", status)
			// Anyone can write such a report, so one a day is recorded for each
			// mailbox for a failure for good and one for any other.
			to := s.Recipient
			if !private.has(to) {
				to = s.Original
			}
			kind := r.store.Index(eventOwnMailbox, strings.ToLower(to))
			if strings.HasPrefix(status, "5") {
				kind += "5"
			}
			n, err := r.store.CountEvents(ctx, eventOwnMailbox, kind, r.now().Add(-24*time.Hour))
			if err != nil || n > 0 {
				return
			}
			if err := r.store.AddEvent(ctx, eventOwnMailbox, kind); err != nil {
				r.log.Error("count report on own mailbox", "err", redact.Err(err))
			}
			if err := r.store.AddFailure(ctx, FailedForward, to, strings.TrimSpace("a delivery report says a mail to your own mailbox was not delivered "+status)); err != nil {
				r.log.Error("record report on own mailbox", "err", redact.Err(err))
			}
			return
		}
	}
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
	key      string   // the report's record in the store
	to       string   // whose mail it was, when no block says it
	readable bool     // the report has status blocks, whoever they name
	verified bool     // the report came to a recipient's own bounce address
	stopped  []string // addresses stopped by this report
	waiting  []string // addresses with a first failure, not stopped yet
	other    []string // failed addresses the bounce address was not made for
}

// ownerBounce handles a delivery report about an owner's reply or start
// mail. rcpt is the address whose own bounce address the report came to:
// only that copy's receiving side saw it. rcpt is "" when the report came
// back to the support address and was matched by the Message-ID it quotes,
// which anyone who got the mail can copy, or came to a bounce address
// without a recipient tag.
//
// Only the report's blocks about the conversation's own addresses, the
// customer and the people kept on Cc, are used, and only the block about
// rcpt can count against an address. A report sent to the customer's
// bounce address that names someone on Cc is passed on and nothing more, so
// a customer who sees their own Return-Path can't cut off the others.
// Anyone can write a delivery report (RFC 3464 section 4.1), so a report
// never stops an address on its own: a verified report only records the
// failure, and the address is stopped when a later verified report says it
// failed again at least a day after the first (RFC 3464 appendix C). The
// report always goes on to the owner, marked as the sending server's claim.
// Anything else to a bounce address is dropped, because no person writes to
// it. With ServiceBounces only the service sees the address, so mail there
// that can't be read as a report on the conversation is passed on instead,
// unless it is about an owner's mailbox, and it acts on no one. Neither does
// a report whose sender is not a mail system.
//
// The note has no queue behind it when a relay service sends it. The report
// is marked as seen only once the note is out, so when that fails, or the
// relay stops in between, the reporting server sends the report again.
func (r *Relay) ownerBounce(ctx context.Context, envFrom, token, rcpt string, msg *Message, raw []byte) (Result, error) {
	verified := rcpt != "" && reportSender(envFrom)
	service := r.cfg.ServiceBounces && token != ""
	if !service && (!reportSender(envFrom) || !deliveryReport(msg) && !otherBounce(msg)) {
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
	seen := r.store.Index("bounce", token+" "+key)
	// The same report can come to two addresses of a conversation at once.
	if !r.begin(seen) {
		return "", ErrInFlight
	}
	defer r.end(seen)
	if held, err := r.heldAfterMaybe(ctx, "note", seen); err != nil {
		return "", err
	} else if held {
		return "", ErrInFlight
	}
	if _, err := r.store.MarkedAt(ctx, seen); err == nil {
		return Dropped, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	all := reportStatuses(msg)
	statuses, err := r.threadStatuses(ctx, t, all)
	if err != nil {
		return "", err
	}
	private := group{owners: r.privateAddresses()}
	about := slices.ContainsFunc(all, func(s recipientStatus) bool {
		return private.has(s.Recipient) || private.has(s.Original)
	})
	if len(statuses) == 0 && (!service || about) {
		r.log.Info("delivery report on no address of its conversation dropped", "thread", redact.Token(token))
		return Dropped, nil
	}
	out := reportOutcome{verified: verified, readable: len(all) > 0, key: seen, to: "to " + rcpt}
	if rcpt == "" {
		cc, err := r.store.ThreadCc(ctx, t.Token)
		if err != nil {
			return "", err
		}
		out.to = "to " + strings.ToLower(t.CustomerAddr)
		if len(cc) > 0 {
			// Not everyone in the conversation got every mail in it.
			out.to = "in the conversation with " + strings.Join(append([]string{strings.ToLower(t.CustomerAddr)}, cc...), ", ")
		}
	}
	done := map[string]bool{}
	for _, s := range statuses {
		if s.Action != "failed" || !strings.HasPrefix(s.Status, "5") || done[s.addr] {
			continue
		}
		done[s.addr] = true
		if !verified {
			continue
		}
		if s.addr != rcpt {
			out.other = append(out.other, s.addr)
			continue
		}
		if why, err := r.suppressed(ctx, s.addr); err == nil {
			if why.Reason == store.SuppressBounced {
				out.stopped = append(out.stopped, s.addr)
			}
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		// A report that comes again because its note failed counts once.
		counted := r.store.Index("bounce-counted", seen+" "+s.addr)
		if once, err := r.store.FirstTime(ctx, counted); err != nil {
			return "", err
		} else if !once {
			out.waiting = append(out.waiting, s.addr)
			continue
		}
		uncount := func(err error) (Result, error) {
			_ = r.store.Forget(context.WithoutCancel(ctx), counted)
			return "", err
		}
		first, err := r.store.RecordBounceFailure(ctx, s.addr, r.now())
		if err != nil {
			return uncount(err)
		}
		if r.now().Sub(first) < reportStopAfter {
			out.waiting = append(out.waiting, s.addr)
			continue
		}
		n, err := r.store.CountEvents(ctx, eventReportStop, "", r.now().Add(-24*time.Hour))
		if err != nil {
			return uncount(err)
		}
		if n >= reportStopDailyLimit {
			r.log.Warn("daily limit of addresses stopped by delivery reports reached", "thread", redact.Token(token))
			out.waiting = append(out.waiting, s.addr)
			continue
		}
		if err := r.store.Suppress(ctx, s.addr, store.SuppressBounced); err != nil {
			return uncount(err)
		}
		r.sent(ctx, eventReportStop)
		out.stopped = append(out.stopped, s.addr)
		r.log.Warn("customer address stopped after repeated delivery reports", "thread", redact.Token(token), "status", s.Status)
	}
	if err := r.passReport(ctx, alias, token, statuses, out, raw); err != nil {
		return "", err
	}
	if _, err := r.store.FirstTime(context.WithoutCancel(ctx), seen); err != nil {
		r.log.Error("passed report not recorded", "err", redact.Err(err))
	}
	return Dropped, nil
}

// threadStatuses keeps the report blocks about the conversation's own
// addresses: its customer and the people kept on Cc. A block counts when
// its Final-Recipient or its Original-Recipient is one of them, since a
// receiving server that forwards the mail names the new address in
// Final-Recipient and the one the relay sent to in Original-Recipient. A
// block about any other address, such as an owner's own mailbox or an
// address a forged report names, is left out. Domains are compared in their
// ASCII form, since that is what went on the wire and what a report names.
func (r *Relay) threadStatuses(ctx context.Context, t store.Thread, all []recipientStatus) ([]recipientStatus, error) {
	addrs := map[string]string{asciiAddr(t.CustomerAddr): strings.ToLower(t.CustomerAddr)}
	cc, err := r.store.ThreadCc(ctx, t.Token)
	if err != nil {
		return nil, err
	}
	for _, a := range cc {
		addrs[asciiAddr(a)] = strings.ToLower(a)
	}
	private := group{owners: r.privateAddresses()}
	var out []recipientStatus
	for _, s := range all {
		for _, a := range []string{s.Recipient, s.Original} {
			if known := addrs[asciiAddr(a)]; known != "" && !private.has(known) {
				s.addr = known
				out = append(out, s)
				break
			}
		}
	}
	return out, nil
}

// asciiAddr is addr in lower case with its domain in ASCII form.
func asciiAddr(addr string) string {
	addr = strings.ToLower(addr)
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return addr
	}
	return addr[:at+1] + asciiDomain(addr[at+1:])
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
// mail, with the report itself attached. A note refused for good is only
// logged. One that fails for a passing reason is returned as an error.
func (r *Relay) passReport(ctx context.Context, alias *mail.Address, token string, statuses []recipientStatus, out reportOutcome, raw []byte) error {
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" {
		return nil
	}
	event := eventOwnerBounce
	if !out.readable {
		event = eventOwnerNews
	}
	n, err := r.store.CountEvents(ctx, event, "", r.now().Add(-24*time.Hour))
	if err != nil {
		return err
	}
	if n >= ownerBounceDailyLimit {
		r.log.Warn("daily limit of passed delivery reports reached", "thread", redact.Token(token))
		return nil
	}
	// The addresses are the ones the owner wrote to, so a bounce of mail
	// that was forwarded on still says which mail it is about.
	about := func(action string) string {
		var to []string
		for _, s := range statuses {
			if (action == "" || s.Action == action) && !slices.Contains(to, s.addr) {
				to = append(to, s.addr)
			}
		}
		return strings.Join(to, ", ")
	}
	who, failed, delayed := about(""), about("failed"), about("delayed")
	if who = "to " + who; len(statuses) == 0 {
		who = out.to
	}
	subject, lead := "News about your mail", "A mail server sent this about your mail "+who+". It is attached."
	switch {
	case failed != "":
		subject, lead = "Your mail was not delivered", "The receiving mail server could not deliver your mail to "+failed+". Its report is attached."
	case delayed != "":
		subject, lead = "Your mail is delayed", "The receiving mail server has not taken your mail to "+delayed+" yet and is still trying. Its report is attached."
	}
	var text strings.Builder
	text.WriteString("\n\n")
	for _, s := range statuses {
		fmt.Fprintf(&text, "To: %s\n", s.addr)
		if asciiAddr(s.Recipient) != asciiAddr(s.addr) {
			fmt.Fprintf(&text, "Sent on to: %s\n", s.Recipient)
		}
		fmt.Fprintf(&text, "Result: %s %s\n", s.Action, s.Status)
		if s.Diagnostic != "" {
			fmt.Fprintf(&text, "Server said: %s\n", s.Diagnostic)
		}
		text.WriteString("\n")
	}
	text.WriteString("This report is what the receiving side says. Delivery reports can be forged, so check it before you act on it.\n")
	if failed != "" && !out.verified {
		text.WriteString("AliasZero did not act on it, because it did not come back the way a report to a recipient's own bounce address does.\n")
	}
	if len(out.other) > 0 {
		fmt.Fprintf(&text, "AliasZero did not act on the part about %s, because the report came back to the bounce address of another recipient.\n",
			strings.Join(out.other, ", "))
	}
	if len(out.waiting) > 0 {
		fmt.Fprintf(&text, "AliasZero still sends to %s. It stops an address only when a later report says it failed again at least a day after the first.\n",
			strings.Join(out.waiting, ", "))
	}
	if len(out.stopped) > 0 {
		fmt.Fprintf(&text, "AliasZero stopped replies and start mail to %s, which failed again at least a day after an earlier report. "+
			"After fixing the address, `aliaszero unsuppress ADDRESS` allows it again.\n", strings.Join(out.stopped, ", "))
	}
	if r.cfg.ServiceBounces && failed != "" {
		text.WriteString("The service that sends your mail may keep a suppression list of its own. If the address works again, remove it there too, or later mail to it is not delivered.\n")
	}
	text.WriteString("\nConversation: " + redact.Token(token) + "\n")
	send := func(note []byte) error {
		err := r.send.Send(ctx, r.noteFrom(alias.Address), owner, note)
		if err != nil {
			r.markMaybeSent(context.WithoutCancel(ctx), "note", out.key, err)
		}
		return err
	}
	err = send(r.reportNote(alias, owner, subject, lead+text.String(), raw))
	if errors.As(sendFailed("", err, true), new(Rejected)) {
		// What is attached can be refused, for example a file type in it.
		// The words alone still tell the owner.
		r.log.Warn("delivery report refused, passing on the note alone", "err", redact.Err(err))
		bare := strings.NewReplacer("sent this about", "sent a message about", " It is attached.", "", " Its report is attached.", "").Replace(lead)
		text.WriteString("\nThe report itself is not attached, because the mail was refused with it.\n")
		err = send(r.plainNote(alias, owner, subject, bare+text.String()))
	}
	if err != nil {
		// The report is the owner's only sign that a reply in this
		// conversation bounced, so its row says which conversation, by the
		// same short id as the note.
		what := "delivery report for conversation " + redact.Token(token)
		if err := sendFailed("pass on delivery report", err, true); !errors.As(err, new(Rejected)) {
			r.failedWith(ctx, FailedReport, owner, what+" not delivered to you yet, the reporting server tries again", err)
			return err
		}
		r.failedWith(ctx, FailedReport, owner, what+" was not delivered to you, your mail provider refused it", err)
		r.log.Error("pass on delivery report", "thread", redact.Token(token), "err", redact.Err(err))
		return nil
	}
	r.sent(ctx, event)
	return nil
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
	if text := qmailText(msg); text != nil && (err != nil || params["boundary"] == "") {
		return qmailStatuses(text)
	}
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
	if text := qmailText(msg); text != nil && (err != nil || params["boundary"] == "") {
		if id := qmailCopyID(text); id != "" {
			if tok, err := r.store.OwnerSentThread(ctx, id); err == nil {
				return tok
			}
		}
		return ""
	}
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

// Some mail servers bounce in forms other than RFC 3464: qmail writes a
// plain text bounce (QSBMF, cr.yp.to/proto/qsbmf.txt), and some servers
// send multipart/report without its report-type or a multipart/mixed that
// holds a message/delivery-status part. From the null sender or a mailer
// daemon such mail is a bounce too. It is read the same way, so the owner
// learns that a reply bounced, and it is never answered.

// qmailIntro opens a QSBMF bounce, and qmailCopy starts the copy of the
// bounced message in it.
const (
	qmailIntro = "Hi. This is the "
	qmailCopy  = "--- Below this line is a copy of the message."
)

// otherBounce reports whether msg is a bounce in one of those forms.
func otherBounce(msg *Message) bool {
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if msg.Header.Get("Content-Type") == "" {
		mt, err = "text/plain", nil
	}
	switch {
	case err != nil:
		return false
	case strings.HasPrefix(mt, "multipart/") && params["boundary"] != "":
		return statusPart(msg.Body, params["boundary"]) != nil
	case mt == "text/plain":
		return qmailText(msg) != nil
	}
	return false
}

// statusPart returns the first message/delivery-status part of a multipart
// body, or nil.
func statusPart(body []byte, boundary string) []byte {
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for range MaxParts {
		p, err := mr.NextPart()
		if err != nil {
			return nil
		}
		mt, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		if mt == "message/delivery-status" || mt == "message/global-delivery-status" {
			data, _ := io.ReadAll(io.LimitReader(p, 64<<10))
			return data
		}
	}
	return nil
}

// qmailText is the text of a QSBMF bounce, or nil when msg is none.
func qmailText(msg *Message) []byte {
	dec, ok := decode(msg.Header.Get("Content-Transfer-Encoding"), msg.Body)
	if !ok {
		return nil
	}
	text := bytes.ReplaceAll(dec[:min(len(dec), 256<<10)], []byte("\r\n"), []byte("\n"))
	if !bytes.HasPrefix(bytes.TrimLeft(text, "\n"), []byte(qmailIntro)) {
		return nil
	}
	return text
}

// qmailStatuses reads the recipient paragraphs of a QSBMF bounce: each
// starts with "<address>:" and may end with an enhanced status code in
// parentheses, such as "(#5.1.1)". A paragraph without one is permanent
// when the bounce says so and temporary otherwise.
func qmailStatuses(text []byte) []recipientStatus {
	body, _, _ := bytes.Cut(text, []byte(qmailCopy))
	paras := strings.Split(string(body), "\n\n")
	permanent := len(paras) > 0 && strings.Contains(paras[0], "permanent error")
	var out []recipientStatus
	for _, p := range paras[1:] {
		p = strings.TrimSpace(p)
		first, rest, _ := strings.Cut(p, "\n")
		if !strings.HasPrefix(first, "<") || !strings.HasSuffix(first, ">:") {
			continue
		}
		addr := strings.TrimSuffix(strings.TrimPrefix(first, "<"), ">:")
		if !plainAddress(addr) {
			continue
		}
		status := ""
		if i := strings.LastIndex(rest, "(#"); i >= 0 {
			if j := strings.IndexByte(rest[i:], ')'); j > 2 && enhancedStatus(rest[i+2:i+j]) {
				status = rest[i+2 : i+j]
			}
		}
		switch {
		case status == "" && permanent:
			status = "5.0.0"
		case status == "":
			status = "4.0.0"
		}
		action := "failed"
		if !strings.HasPrefix(status, "5") {
			action = "delayed"
		}
		diag := strings.Join(strings.Fields(rest), " ")
		if len(diag) > 300 {
			diag = diag[:300]
		}
		out = append(out, recipientStatus{Recipient: addr, Action: action, Status: status, Diagnostic: diag})
	}
	return out
}

// qmailCopyID is the Message-ID of the bounced message that a QSBMF bounce
// copies after its separator line.
func qmailCopyID(text []byte) string {
	_, cp, ok := bytes.Cut(text, []byte(qmailCopy))
	if !ok {
		return ""
	}
	h, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(bytes.TrimLeft(cp, "\n")))).ReadMIMEHeader()
	if err != nil && len(h) == 0 {
		return ""
	}
	return firstID(h.Get("Message-Id"))
}

// aReport reports whether msg is a delivery report the relay reads: RFC
// 3464, or from the null sender or a mail system, one of the other forms.
func aReport(envFrom string, msg *Message) bool {
	return deliveryReport(msg) || fromMailSystem(envFrom, msg) && otherBounce(msg)
}
