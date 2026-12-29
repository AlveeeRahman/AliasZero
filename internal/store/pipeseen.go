package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// States of a row in the list of opened sealed mail (pipe_seen).
const (
	// SealedTaken: the mail is being handled now.
	SealedTaken = "taken"
	// SealedDone: the mail was handed on, so a copy that comes again is
	// dropped.
	SealedDone = "done"
)

// SealedMax caps the rows of the list. At the cap no row that is still
// needed is removed, since that would let its mail be opened a second time.
// New sealed mail waits instead, see ErrSealedListFull. Each sender domain
// may hold at most as many rows as are still free.
const SealedMax = 200000

// SealedTakeover is how long a taken row may stand before another handling
// of the same mail may take it over. The server gives a message at most ten
// minutes (server.RelayTime), so an older taken row is left by a run that
// stopped, for example a restart in the middle of a send.
const SealedTakeover = 15 * time.Minute

// ErrSealedListFull means the list of opened sealed mail is at SealedMax
// with rows that are all still needed. The mail gets a temporary error and
// its sending server tries again later.
var ErrSealedListFull = errors.New("the list of opened sealed mail is full, try again later")

func (s *Store) sealedKey(id [32]byte) string {
	return s.seal.Index("pipe-seen", hex.EncodeToString(id[:]))
}

// ClaimSealed takes the sealed mail named id for handling. It returns "" when
// this call took it, SealedDone when it was handed on before, and
// SealedTaken when another handling of it is under way. until is the time
// after which the mail is too old to open anyway, so its row is no longer
// needed. The row lives in the database, so a restart does not empty the
// list. sender is the sealed mail's From address: a sender's domain may
// hold at most as many rows as are still free, as in the quarantine, so
// one domain can't fill the list for everyone else.
func (s *Store) ClaimSealed(ctx context.Context, id [32]byte, sender string, until, now time.Time) (string, error) {
	key := s.sealedKey(id)
	nowS := now.UTC().Format(stamp)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var state, rowUntil, takenAt string
	err = tx.QueryRowContext(ctx, `SELECT state, until, taken_at FROM pipe_seen WHERE key = ?`, key).Scan(&state, &rowUntil, &takenAt)
	switch {
	case err == nil && rowUntil > nowS:
		if state == SealedDone {
			return SealedDone, nil
		}
		if takenAt > now.Add(-SealedTakeover).UTC().Format(stamp) {
			return SealedTaken, nil
		}
		// A taken row left by a run that stopped: take it over.
		if _, err := tx.ExecContext(ctx, `UPDATE pipe_seen SET state = ?, taken_at = ? WHERE key = ?`, SealedTaken, nowS, key); err != nil {
			return "", err
		}
		return "", tx.Commit()
	case err == nil:
		// The row ran out. The mail is too old to open now, but the row is
		// replaced so the list stays right if the clock moved back.
		if _, err := tx.ExecContext(ctx, `DELETE FROM pipe_seen WHERE key = ?`, key); err != nil {
			return "", err
		}
	case !errors.Is(err, sql.ErrNoRows):
		return "", err
	}
	domain := s.shareKey(sender)
	fits := func() (bool, error) {
		var n, own int
		err := tx.QueryRowContext(ctx, `SELECT count(*), count(CASE WHEN domain_key = ? THEN 1 END) FROM pipe_seen`, domain).Scan(&n, &own)
		return own < SealedMax-n, err
	}
	ok, err := fits()
	if err != nil {
		return "", err
	}
	if !ok {
		if _, err := tx.ExecContext(ctx, `DELETE FROM pipe_seen WHERE until <= ?`, nowS); err != nil {
			return "", err
		}
		if ok, err = fits(); err != nil {
			return "", err
		} else if !ok {
			return "", ErrSealedListFull
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pipe_seen (key, state, until, taken_at, domain_key) VALUES (?, ?, ?, ?, ?)`,
		key, SealedTaken, until.UTC().Format(stamp), nowS, domain); err != nil {
		return "", err
	}
	return "", tx.Commit()
}

// FinishSealed marks the sealed mail named id as handed on.
func (s *Store) FinishSealed(ctx context.Context, id [32]byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE pipe_seen SET state = ? WHERE key = ?`, SealedDone, s.sealedKey(id))
	return err
}

// ReleaseSealed gives back a claim that settled nothing, so a retry of the
// same mail goes through. A row already marked done is kept.
func (s *Store) ReleaseSealed(ctx context.Context, id [32]byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM pipe_seen WHERE key = ? AND state = ?`, s.sealedKey(id), SealedTaken)
	return err
}

// SealedCount returns how many rows the list holds, for doctor and tests.
func (s *Store) SealedCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM pipe_seen`).Scan(&n)
	return n, err
}
