package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SendingKeep is how long the record of a forward that may have gone out is
// kept. Only 1.x builds wrote these records, for Resend's idempotency keys.
// Version 2 writes none, and the cleanup removes the old ones.
const SendingKeep = 48 * time.Hour

// Sending is what a forward used, written before it is handed to the mail
// provider. A retry of the same mail reuses it, so the provider sees the
// same message under the same idempotency key.
type Sending struct {
	Token string
	MsgID string
	Date  time.Time
}

func (s *Store) sendingID(key string) string { return s.seal.Index("sending", key) }

// StartSending records what the forward of the mail with this key uses. A
// record already there is kept, so a retry never changes it.
func (s *Store) StartSending(ctx context.Context, key string, p Sending) error {
	id := s.sendingID(key)
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO sending (id, token, msg_id, date, created_at) VALUES (?, ?, ?, ?, ?)`,
		id, s.seal.Seal(p.Token, "sending:"+id+":token"), s.seal.Seal(p.MsgID, "sending:"+id+":msg_id"),
		p.Date.UTC().Format(time.RFC3339), time.Now().UTC().Format(stamp))
	return err
}

// PendingSend returns the record of a forward of this mail that may have
// gone out, or ErrNotFound.
func (s *Store) PendingSend(ctx context.Context, key string) (Sending, error) {
	id := s.sendingID(key)
	var tok, msgID, date string
	err := s.db.QueryRowContext(ctx, `SELECT token, msg_id, date FROM sending WHERE id = ? AND created_at >= ?`,
		id, time.Now().UTC().Add(-SendingKeep).Format(stamp)).Scan(&tok, &msgID, &date)
	if errors.Is(err, sql.ErrNoRows) {
		return Sending{}, ErrNotFound
	}
	if err != nil {
		return Sending{}, err
	}
	var p Sending
	if p.Token, err = s.seal.Open(tok, "sending:"+id+":token"); err != nil {
		return Sending{}, err
	}
	if p.MsgID, err = s.seal.Open(msgID, "sending:"+id+":msg_id"); err != nil {
		return Sending{}, err
	}
	if p.Date, err = time.Parse(time.RFC3339, date); err != nil {
		return Sending{}, err
	}
	return p, nil
}

// DoneSending removes the record once the forward is recorded as sent, or
// is known not to have gone out.
func (s *Store) DoneSending(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sending WHERE id = ?`, s.sendingID(key))
	return err
}
