package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// BounceFailureKeep is how long a failure recorded from a delivery report
// counts. A second failure for the same address within this time, and at
// least a day after the first, is what lets the relay stop the address.
const BounceFailureKeep = 30 * 24 * time.Hour

func (s *Store) bounceFailKey(addr string) string {
	return s.seal.Index("bounce-fail", strings.ToLower(strings.TrimSpace(addr)))
}

// RecordBounceFailure notes that a delivery report said mail to addr failed
// for good at time at, and returns when the first failure still counted was
// seen. A first failure older than BounceFailureKeep starts over. Only a
// blind index of the address is kept.
func (s *Store) RecordBounceFailure(ctx context.Context, addr string, at time.Time) (time.Time, error) {
	k := s.bounceFailKey(addr)
	at = at.UTC()
	var first string
	err := s.db.QueryRowContext(ctx, `SELECT first_at FROM bounce_failures WHERE addr_key = ?`, k).Scan(&first)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = s.db.ExecContext(ctx, `INSERT INTO bounce_failures (addr_key, first_at, last_at, n) VALUES (?, ?, ?, 1)
			ON CONFLICT(addr_key) DO UPDATE SET last_at = excluded.last_at, n = n + 1`,
			k, at.Format(stamp), at.Format(stamp))
		if err != nil {
			return time.Time{}, err
		}
		return s.firstBounceFailure(ctx, k)
	case err != nil:
		return time.Time{}, err
	}
	if t := parseTime(first); at.Sub(t) > BounceFailureKeep {
		_, err = s.db.ExecContext(ctx, `UPDATE bounce_failures SET first_at = ?, last_at = ?, n = 1 WHERE addr_key = ?`,
			at.Format(stamp), at.Format(stamp), k)
		return at, err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE bounce_failures SET last_at = ?, n = n + 1 WHERE addr_key = ?`, at.Format(stamp), k); err != nil {
		return time.Time{}, err
	}
	return parseTime(first), nil
}

func (s *Store) firstBounceFailure(ctx context.Context, k string) (time.Time, error) {
	var first string
	if err := s.db.QueryRowContext(ctx, `SELECT first_at FROM bounce_failures WHERE addr_key = ?`, k).Scan(&first); err != nil {
		return time.Time{}, err
	}
	return parseTime(first), nil
}
