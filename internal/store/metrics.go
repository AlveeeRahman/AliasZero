package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"
)

// FailureKeep is how long a failed send stays in the list.
const FailureKeep = 30 * 24 * time.Hour

// Failure is one send the mail provider did not take.
type Failure struct {
	ID     string
	Kind   string // forward, reply, start or note
	Rcpt   string
	Reason string
	At     time.Time
}

// AddFailure records a send the mail provider did not take. reason must
// already have addresses masked.
func (s *Store) AddFailure(ctx context.Context, kind, rcpt, reason string) error {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	id := hex.EncodeToString(b)
	_, err := s.db.ExecContext(ctx, `INSERT INTO failures (id, kind, rcpt, reason, created_at) VALUES (?, ?, ?, ?, ?)`,
		id, kind, s.seal.Seal(rcpt, "failures:"+id+":rcpt"), s.seal.Seal(reason, "failures:"+id+":reason"), now())
	return err
}

// ListFailures lists the newest failed sends first, at most limit.
func (s *Store) ListFailures(ctx context.Context, limit int) ([]Failure, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, rcpt, reason, created_at FROM failures ORDER BY created_at DESC, id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Failure
	for rows.Next() {
		var f Failure
		var rcpt, reason, at string
		if err := rows.Scan(&f.ID, &f.Kind, &rcpt, &reason, &at); err != nil {
			return nil, err
		}
		if f.Rcpt, err = s.seal.Open(rcpt, "failures:"+f.ID+":rcpt"); err != nil {
			return nil, err
		}
		if f.Reason, err = s.seal.Open(reason, "failures:"+f.ID+":reason"); err != nil {
			return nil, err
		}
		f.At = parseTime(at)
		out = append(out, f)
	}
	return out, rows.Err()
}

// EventCounts counts events since a time, by kind. Events are kept 48
// hours.
func (s *Store) EventCounts(ctx context.Context, since time.Time) (map[string]int, error) {
	return s.countBy(ctx, `SELECT kind, count(*) FROM events WHERE created_at >= ? GROUP BY kind`, since.UTC().Format(stamp))
}

// SuppressedCounts counts stopped customer addresses, by reason.
func (s *Store) SuppressedCounts(ctx context.Context) (map[string]int, error) {
	return s.countBy(ctx, `SELECT reason, count(*) FROM suppressed GROUP BY reason`)
}

// QuarantineCounts counts held mail, by reason.
func (s *Store) QuarantineCounts(ctx context.Context) (map[string]int, error) {
	return s.countBy(ctx, `SELECT reason, count(*) FROM quarantine GROUP BY reason`)
}

func (s *Store) countBy(ctx context.Context, q string, args ...any) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}
