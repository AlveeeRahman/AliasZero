package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Suppression reasons. They come from the mail provider's delivery events.
const (
	SuppressBounced    = "bounced"    // the recipient's server refused the mail for good
	SuppressComplained = "complained" // the recipient marked the mail as spam
	SuppressProvider   = "suppressed" // the provider itself stopped sending to the address
)

// Suppression is one address the relay no longer sends to.
type Suppression struct {
	Addr   string
	Reason string
	At     time.Time
}

func (s *Store) suppressKey(addr string) string {
	return s.seal.Index("suppressed", strings.ToLower(strings.TrimSpace(addr)))
}

// Suppress records that mail to addr must not be sent any more. A second
// event for the same address keeps the first time and the newest reason.
func (s *Store) Suppress(ctx context.Context, addr, reason string) error {
	addr = strings.ToLower(strings.TrimSpace(addr))
	k := s.suppressKey(addr)
	_, err := s.db.ExecContext(ctx, `INSERT INTO suppressed (addr_key, addr, reason, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(addr_key) DO UPDATE SET reason = excluded.reason`,
		k, s.seal.Seal(addr, "suppressed:"+k), reason, now())
	return err
}

// Suppressed reports why and since when addr is suppressed, or ErrNotFound.
func (s *Store) Suppressed(ctx context.Context, addr string) (Suppression, error) {
	k := s.suppressKey(addr)
	var sealed, reason, at string
	err := s.db.QueryRowContext(ctx, `SELECT addr, reason, created_at FROM suppressed WHERE addr_key = ?`, k).Scan(&sealed, &reason, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return Suppression{}, ErrNotFound
	}
	if err != nil {
		return Suppression{}, err
	}
	plain, err := s.seal.Open(sealed, "suppressed:"+k)
	return Suppression{Addr: plain, Reason: reason, At: parseTime(at)}, err
}

// Unsuppress lets the relay send to addr again and forgets the failures
// delivery reports recorded for it. It reports whether the address was
// suppressed.
func (s *Store) Unsuppress(ctx context.Context, addr string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM suppressed WHERE addr_key = ?`, s.suppressKey(addr))
	if err != nil {
		return false, err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM bounce_failures WHERE addr_key = ?`, s.bounceFailKey(addr)); err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListSuppressed lists every suppressed address, newest first.
func (s *Store) ListSuppressed(ctx context.Context) ([]Suppression, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT addr_key, addr, reason, created_at FROM suppressed ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Suppression
	for rows.Next() {
		var k, sealed, reason, at string
		if err := rows.Scan(&k, &sealed, &reason, &at); err != nil {
			return nil, err
		}
		plain, err := s.seal.Open(sealed, "suppressed:"+k)
		if err != nil {
			return nil, err
		}
		out = append(out, Suppression{Addr: plain, Reason: reason, At: parseTime(at)})
	}
	return out, rows.Err()
}
