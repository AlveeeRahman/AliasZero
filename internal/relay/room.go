package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"mime"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/scanroom"
	"github.com/AlveeeRahman/AliasZero/internal/shield"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// roomTries is how often a mail goes to the scan room before the owner is
// told that no copy could be made.
const roomTries = 3

// roomMailLimit is how many bytes of safe copies go into one mail to the
// owner. Base64 makes them a third larger, and sending services refuse
// mail of more than about 25 MB.
var roomMailLimit = 16 << 20

// VisitScanRoom opens the scan room when documents wait for it, and sends the
// owner a mail with pictures of their pages. It returns how many mails were
// dealt with. The original stays kept either way.
func (r *Relay) VisitScanRoom(ctx context.Context) (int, error) {
	if r.cfg.ScanRoom == "" {
		return 0, nil
	}
	jobs, err := r.store.RoomJobs(ctx)
	if err != nil || len(jobs) == 0 {
		return 0, err
	}
	r.shieldMu.Lock()
	wait := r.roomWait
	r.shieldMu.Unlock()
	if r.now().Before(wait) {
		return 0, nil // the room failed a short while ago
	}
	r.refresh(ctx)
	room, err := scanroom.Open(ctx, r.cfg.ScanRoom)
	if err != nil {
		return r.roomDown(ctx, jobs, err)
	}
	defer func() {
		if err := room.Close(); errors.Is(err, scanroom.ErrDesync) {
			r.log.Error("ALARM: the scan room sent more than it was asked for", "err", redact.Err(err))
			r.sent(ctx, eventRoomAlarm)
		} else if err != nil {
			r.log.Warn("scan room ended with an error", "err", redact.Err(err))
		}
	}()
	done := 0
	for _, j := range jobs {
		if err := r.store.RoomJobTried(ctx, j.ID); err != nil {
			return done, err
		}
		h, err := r.store.Quarantined(ctx, j.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return done, err
		}
		res, err := r.copies(ctx, room, h.Raw)
		if err != nil && j.Tries+1 < roomTries {
			r.backOff(j.Tries + 1)
			return done, err // the room is gone, the next pass opens it again
		}
		if serr := r.sendCopies(ctx, h, res); serr != nil {
			if j.Tries+1 < roomTries {
				r.backOff(j.Tries + 1)
				return done, serr
			}
			// Tried often enough: the original stays kept, and the job ends,
			// so it does not hold up the ones behind it.
			r.log.Error("the safe copies could not be sent, the original stays kept", "id", h.ID, "err", redact.Err(serr))
		}
		if err := r.store.RoomJobDone(ctx, j.ID); err != nil {
			return done, err
		}
		done++
		if err != nil || len(res.late) > 0 {
			break // what still waits is read on the next visit
		}
	}
	r.shieldMu.Lock()
	r.roomWait = time.Time{}
	r.shieldMu.Unlock()
	return done, nil
}

// backOff waits 2^tries minutes before the next visit, so a room that can't
// be reached is not started again every minute.
func (r *Relay) backOff(tries int) {
	r.shieldMu.Lock()
	defer r.shieldMu.Unlock()
	r.roomWait = r.now().Add(time.Minute << min(tries, 10))
}

// roomDown counts a try for every waiting mail when the room can't be
// reached. On the last try the owner is told that the documents stay held,
// so nothing waits for good. A document that needed the room never comes
// as it was: the room may be down because a document stopped it.
func (r *Relay) roomDown(ctx context.Context, jobs []store.RoomJob, cause error) (int, error) {
	done, least := 0, roomTries
	for _, j := range jobs {
		if err := r.store.RoomJobTried(ctx, j.ID); err != nil {
			return done, err
		}
		if j.Tries+1 < roomTries {
			least = min(least, j.Tries+1)
			continue
		}
		h, err := r.store.Quarantined(ctx, j.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return done, err
		}
		var gone []string
		for _, d := range r.roomDocs(ctx, h.Raw) {
			gone = append(gone, d.Name)
		}
		if err := r.sendCopies(ctx, h, roomResult{gone: gone}); err != nil {
			r.log.Error("the note about held documents could not be sent, the original stays kept", "id", h.ID, "err", redact.Err(err))
		}
		if err := r.store.RoomJobDone(ctx, j.ID); err != nil {
			return done, err
		}
		done++
	}
	r.backOff(least)
	return done, cause
}

// roomDocs are the documents of a kept mail that wait for the room.
func (r *Relay) roomDocs(ctx context.Context, raw []byte) []shield.Doc {
	msg, err := Parse(raw)
	if err != nil {
		return nil
	}
	_, _, rep, err := r.cfg.Clean(ctx, content(msg.Header), msg.Body, shield.Options{Room: true})
	if err != nil {
		return nil
	}
	return rep.Room
}

type safeCopy struct {
	name string
	pdf  []byte
}

// roomResult is what became of the documents of one kept mail.
type roomResult struct {
	ok     []safeCopy
	lost   []string // could not be turned into pictures
	jammed []string // crashed or jammed their reader
	late   []string // not finished when the time for the whole batch ran out
	gone   []string // never tried, because the room could not be reached or stopped
	big    []string // turned into pictures too large to mail with the others
}

// copies turns the documents of a kept mail into safe copies. An error means
// the room went away.
func (r *Relay) copies(ctx context.Context, room *scanroom.Room, raw []byte) (res roomResult, err error) {
	docs := r.roomDocs(ctx, raw)
	total := 0 // bytes of safe copies kept for the mail
	for i, d := range docs {
		p, err := room.PDF(d.Kind, d.Data)
		switch {
		case errors.Is(err, scanroom.ErrFailed):
			res.lost = append(res.lost, d.Name)
		case errors.Is(err, scanroom.ErrLate):
			// Held with a note, never sent as it came: this document, or one
			// before it, may have been made to use up the time.
			r.log.Warn("the scan room ran out of time, documents stay held", "documents", len(docs)-i)
			for _, d := range docs[i:] {
				res.late = append(res.late, d.Name)
			}
			return res, nil
		case errors.Is(err, scanroom.ErrTooBig):
			res.big = append(res.big, d.Name)
		case errors.Is(err, scanroom.ErrJammed):
			r.log.Error("ALARM: a document crashed or jammed its reader in the scan room", "kind", d.Kind)
			r.sent(ctx, eventRoomAlarm)
			res.jammed = append(res.jammed, d.Name)
		case errors.Is(err, scanroom.ErrDesync):
			// The room answered out of turn, so it was taken over, and no
			// answer it gave for this mail can be trusted: one may be the
			// picture of another document. Nothing of this mail is mailed.
			r.log.Error("ALARM: the scan room answered for another document, its answers are not used")
			r.sent(ctx, eventRoomAlarm)
			for _, c := range res.ok {
				res.lost = append(res.lost, c.name)
			}
			res.ok = nil
			res.lost = append(res.lost, d.Name)
			for _, d := range docs[i+1:] {
				res.gone = append(res.gone, d.Name)
			}
			return res, err
		case err != nil:
			// The room went away while it read this document, which may be
			// what broke it. Neither it nor the ones after it come as they
			// were: they stay held.
			res.lost = append(res.lost, d.Name)
			for _, d := range docs[i+1:] {
				res.gone = append(res.gone, d.Name)
			}
			return res, err
		case total+len(p) > roomMailLimit:
			// The pictures of a page are large, and a room that a document
			// took over can answer with the largest pages it may.
			res.big = append(res.big, d.Name)
		default:
			total += len(p)
			res.ok = append(res.ok, safeCopy{d.Name, p})
		}
	}
	return res, nil
}

// sendCopies mails the owner the safe copies of a kept mail. A document that
// needed the room never comes as it was, whatever became of it: one the room
// could not turn, that jammed it, used up its time, or that the room never
// read because it could not be reached or stopped. It stays held, and the
// mail says how to get the original.
func (r *Relay) sendCopies(ctx context.Context, h store.Held, res roomResult) error {
	alias := r.aliasByAddress(h.Alias)
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" || len(res.ok)+len(res.lost)+len(res.gone)+len(res.jammed)+len(res.late)+len(res.big) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("[AliasZero] This belongs to the mail from " + h.Sender + " to " + alias.Address + ".\r\n\r\n")
	subject := "Safe copy of an attachment"
	if len(res.ok) == 0 {
		subject = "No safe copy of an attachment"
	}
	if len(res.ok) > 0 {
		b.WriteString("The attached PDF holds pictures of the pages, so nothing in it can run.\r\n")
	}
	for _, n := range res.lost {
		b.WriteString("No safe copy could be made of " + n + ".\r\n")
	}
	for _, n := range res.late {
		b.WriteString("Held: there was no time left to make a safe copy of " + n + ". Documents that take very long can be a trick, so open the original only if you trust the sender.\r\n")
	}
	for _, n := range res.gone {
		b.WriteString("Held: no safe copy could be made of " + n + ", because the scan room could not be reached or stopped. Open the original only if you trust the sender.\r\n")
	}
	for _, n := range res.big {
		b.WriteString("Held: the safe copy of " + n + " is too large to mail with the others.\r\n")
	}
	for _, n := range res.jammed {
		subject = "Warning about an attachment"
		b.WriteString("WARNING: " + n + " crashed or jammed the program that opened it in the scan room. Ordinary documents do not do that, so don't open the original.\r\n")
	}
	b.WriteString("\r\nThe document was taken out because it can hold code that AliasZero can't remove by itself.\r\n")
	b.WriteString("The original is kept for 30 days.\r\n")
	from := &mail.Address{Name: aliasName(alias), Address: alias.Address}
	var replyTo *mail.Address
	if get := r.releaseAddress(ctx, h.ID, owner, alias); get != "" {
		b.WriteString("To get it, reply to this mail. What you write in the reply is not sent to anyone.\r\n")
		b.WriteString("The reply goes to " + get + ".\r\n")
		from = &mail.Address{Name: aliasName(alias), Address: get}
		replyTo = from
	}
	b.WriteString("On the server, run: aliaszero release " + h.ID + "\r\n")

	const bound = "az_safe_copy_7f3b91d2c5"
	var body bytes.Buffer
	body.WriteString("--" + bound + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + lines64([]byte(b.String())))
	for _, c := range res.ok {
		n := map[string]string{"filename": c.name + " (safe copy).pdf"}
		body.WriteString("\r\n--" + bound + "\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: " +
			mime.FormatMediaType("attachment", n) + "\r\n\r\n" + lines64(c.pdf))
	}
	body.WriteString("\r\n--" + bound + "--\r\n")
	head := textproto.MIMEHeader{}
	head.Set("Mime-Version", "1.0")
	head.Set("Content-Type", `multipart/mixed; boundary="`+bound+`"`)
	out := Outgoing{
		From: from, ReplyTo: replyTo, To: &mail.Address{Address: owner},
		Subject: subject, Date: r.now(), MessageID: NewMessageID(r.domainOf(alias.Address)),
		Extra: [][2]string{{"Auto-Submitted", "auto-generated"}},
	}
	// The forward names the customer's id last in References, so the mail app
	// puts this beside it.
	if msg, err := Parse(h.Raw); err == nil {
		if id := firstID(msg.Header.Get("Message-Id")); id != "" && shortID(id) != "" {
			out.InReplyTo, out.References = id, []string{id}
		}
	}
	// A safe copy is a send like a forward: it counts toward the daily cap
	// and waits for the next visit when the cap is used up.
	if err := r.underDailyLimit(ctx, eventSent, alias); err != nil {
		return err
	}
	if err := r.send.Send(ctx, alias.Address, owner, out.Build(&Message{Header: head, Body: body.Bytes()})); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		return err
	}
	r.sent(ctx, eventSent)
	return nil
}

func lines64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var o strings.Builder
	for len(s) > 76 {
		o.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	return o.String() + s
}
