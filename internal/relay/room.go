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

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/scanroom"
	"github.com/AlveeeRahman/AliasZero/internal/shield"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// roomTries is how often a mail goes to the scan room before the owner is
// told that no copy could be made.
const roomTries = 3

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
	r.refresh(ctx)
	room, err := scanroom.Open(ctx, r.cfg.ScanRoom)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err := room.Close(); err != nil {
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
		copies, lost, jammed, err := r.copies(ctx, room, h.Raw)
		if err != nil && j.Tries+1 < roomTries {
			return done, err // the room is gone, the next pass opens it again
		}
		if err := r.sendCopies(ctx, h, copies, lost, jammed); err != nil {
			return done, err
		}
		if err := r.store.RoomJobDone(ctx, j.ID); err != nil {
			return done, err
		}
		done++
		if err != nil {
			break
		}
	}
	return done, nil
}

type safeCopy struct {
	name string
	pdf  []byte
}

func (r *Relay) copies(ctx context.Context, room *scanroom.Room, raw []byte) (ok []safeCopy, lost, jammed []string, err error) {
	msg, err := Parse(raw)
	if err != nil {
		return nil, nil, nil, nil
	}
	_, _, rep, err := r.cfg.Clean(ctx, content(msg.Header), msg.Body, shield.Options{Room: true})
	if err != nil {
		return nil, nil, nil, nil
	}
	for i, d := range rep.Room {
		p, err := room.PDF(d.Kind, d.Data)
		switch {
		case errors.Is(err, scanroom.ErrFailed):
			lost = append(lost, d.Name)
		case errors.Is(err, scanroom.ErrJammed):
			r.log.Error("ALARM: a document crashed or jammed its reader in the scan room", "kind", d.Kind)
			r.sent(ctx, eventRoomAlarm)
			jammed = append(jammed, d.Name)
		case err != nil:
			for _, d := range rep.Room[i:] {
				lost = append(lost, d.Name)
			}
			return ok, lost, jammed, err
		default:
			ok = append(ok, safeCopy{d.Name, p})
		}
	}
	return ok, lost, jammed, nil
}

func (r *Relay) sendCopies(ctx context.Context, h store.Held, ok []safeCopy, lost, jammed []string) error {
	alias := r.aliasByAddress(h.Alias)
	owner := r.groupFor(alias.Address).forwardTo
	if owner == "" || len(ok)+len(lost)+len(jammed) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("[AliasZero] This belongs to the mail from " + h.Sender + " to " + alias.Address + ".\r\n\r\n")
	if len(ok) > 0 {
		b.WriteString("The attached PDF holds pictures of the pages, so nothing in it can run.\r\n")
	}
	for _, n := range lost {
		b.WriteString("No safe copy could be made of " + n + ".\r\n")
	}
	subject := "Safe copy of an attachment"
	for _, n := range jammed {
		subject = "Warning about an attachment"
		b.WriteString("WARNING: " + n + " crashed or jammed the program that opened it in the scan room. Ordinary documents do not do that, so don't open the original.\r\n")
	}
	b.WriteString("The original is kept for 30 days. To get it, run: aliaszero release " + h.ID + "\r\n")

	const bound = "az_safe_copy_7f3b91d2c5"
	var body bytes.Buffer
	body.WriteString("--" + bound + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + lines64([]byte(b.String())))
	for _, c := range ok {
		n := map[string]string{"filename": c.name + " (safe copy).pdf"}
		body.WriteString("\r\n--" + bound + "\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: " +
			mime.FormatMediaType("attachment", n) + "\r\n\r\n" + lines64(c.pdf))
	}
	body.WriteString("\r\n--" + bound + "--\r\n")
	head := textproto.MIMEHeader{}
	head.Set("Mime-Version", "1.0")
	head.Set("Content-Type", `multipart/mixed; boundary="`+bound+`"`)
	out := Outgoing{
		From: &mail.Address{Name: aliasName(alias), Address: alias.Address}, To: &mail.Address{Address: owner},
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
	if err := r.send.Send(ctx, alias.Address, owner, out.Build(&Message{Header: head, Body: body.Bytes()})); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		return err
	}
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
