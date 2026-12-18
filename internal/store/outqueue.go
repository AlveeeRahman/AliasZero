package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"
)

// Queued is one outgoing mail that could not be delivered yet.
type Queued struct {
	ID        string
	From      string
	Rcpt      string
	Raw       []byte
	Created   time.Time
	Next      time.Time
	Tries     int
	LastError string
	Notified  bool
}

func (s *Store) queueAD(id, col string) string { return "outqueue:" + id + ":" + col }

// Enqueue keeps a mail for another try at next.
func (s *Store) Enqueue(ctx context.Context, from, rcpt string, raw []byte, lastErr string, next time.Time) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	_, err := s.db.ExecContext(ctx, `INSERT INTO outqueue (id, env_from, rcpt, raw, created_at, next_at, tries, last_error) VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
		id,
		s.seal.Seal(from, s.queueAD(id, "env_from")),
		s.seal.Seal(rcpt, s.queueAD(id, "rcpt")),
		s.seal.Seal(string(raw), s.queueAD(id, "raw")),
		now(), next.UTC().Format(stamp),
		s.seal.Seal(lastErr, s.queueAD(id, "last_error")))
	return id, err
}

// DueQueued returns up to limit queued mails whose next try is at or before t.
func (s *Store) DueQueued(ctx context.Context, t time.Time, limit int) ([]Queued, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, env_from, rcpt, raw, created_at, next_at, tries, last_error, notified FROM outqueue WHERE next_at <= ? ORDER BY next_at LIMIT ?`, t.UTC().Format(stamp), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Queued
	for rows.Next() {
		var q Queued
		var from, rcpt, raw, created, next, last string
		var notified int
		if err := rows.Scan(&q.ID, &from, &rcpt, &raw, &created, &next, &q.Tries, &last, &notified); err != nil {
			return nil, err
		}
		if q.From, err = s.seal.Open(from, s.queueAD(q.ID, "env_from")); err != nil {
			return nil, err
		}
		if q.Rcpt, err = s.seal.Open(rcpt, s.queueAD(q.ID, "rcpt")); err != nil {
			return nil, err
		}
		r, err := s.seal.Open(raw, s.queueAD(q.ID, "raw"))
		if err != nil {
			return nil, err
		}
		q.Raw = []byte(r)
		if q.LastError, err = s.seal.Open(last, s.queueAD(q.ID, "last_error")); err != nil {
			return nil, err
		}
		q.Created, q.Next, q.Notified = parseTime(created), parseTime(next), notified == 1
		out = append(out, q)
	}
	return out, rows.Err()
}

// Requeue records a failed try and sets the next one.
func (s *Store) Requeue(ctx context.Context, id, lastErr string, next time.Time, notified bool) error {
	n := 0
	if notified {
		n = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE outqueue SET tries = tries + 1, next_at = ?, last_error = ?, notified = ? WHERE id = ?`,
		next.UTC().Format(stamp), s.seal.Seal(lastErr, s.queueAD(id, "last_error")), n, id)
	return err
}

// Postpone moves a mail's next try to next without counting a try, for a
// mail that was not tried because its destination did not answer.
func (s *Store) Postpone(ctx context.Context, id string, next time.Time, notified bool) error {
	n := 0
	if notified {
		n = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE outqueue SET next_at = ?, notified = ? WHERE id = ?`, next.UTC().Format(stamp), n, id)
	return err
}

// Dequeue removes a mail that was delivered or given up.
func (s *Store) Dequeue(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM outqueue WHERE id = ?`, id)
	return err
}

// QueueStats is how many mails wait and when the oldest was queued.
func (s *Store) QueueStats(ctx context.Context) (n int, oldest time.Time, err error) {
	var o *string
	if err = s.db.QueryRowContext(ctx, `SELECT count(*), min(created_at) FROM outqueue`).Scan(&n, &o); err != nil || o == nil {
		return n, time.Time{}, err
	}
	return n, parseTime(*o), nil
}

// DropQueued removes a queued mail by id and reports whether there was one.
func (s *Store) DropQueued(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM outqueue WHERE id = ?`, strings.ToLower(strings.TrimSpace(id)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RetryQueued sets a queued mail's next try to now, also one whose tries
// were stopped, and clears its notice so a new failure is reported again.
// It reports whether there was one.
func (s *Store) RetryQueued(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE outqueue SET next_at = ?, notified = 0 WHERE id = ?`,
		time.Now().UTC().Format(stamp), strings.ToLower(strings.TrimSpace(id)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
