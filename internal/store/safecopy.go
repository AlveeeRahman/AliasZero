package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// SafeCopy is the index row of one safe copy (internal/safecopy). It holds
// no address and no subject: those are only inside the sealed file, which
// the server itself can't open.
type SafeCopy struct {
	ID       string
	Kind     string // forward, reply, start or queued
	Reason   string // refused, waiting or given-up
	Size     int64  // bytes of the sealed file
	Tries    int    // failed sends seen for this mail
	Post     string // "", pending, posted or stopped
	PostTry  int
	PostNext time.Time
	Created  time.Time
	Updated  time.Time
}

// Post states of a safe copy.
const (
	SafePostPending = "pending"
	SafePostDone    = "posted"
	SafePostStopped = "stopped"
)

func (s *Store) safeKey(key string) string { return s.seal.Index("safe-copy", key) }

// NewSafeID returns a random id for a new safe copy.
func NewSafeID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

const safeCols = `id, kind, reason, size, tries, post, post_tries, post_next, created_at, updated_at`

func scanSafe(sc interface{ Scan(...any) error }) (SafeCopy, error) {
	var c SafeCopy
	var next, created, updated string
	if err := sc.Scan(&c.ID, &c.Kind, &c.Reason, &c.Size, &c.Tries, &c.Post, &c.PostTry, &next, &created, &updated); err != nil {
		return c, err
	}
	if next != "" {
		c.PostNext = parseTime(next)
	}
	c.Created, c.Updated = parseTime(created), parseTime(updated)
	return c, nil
}

// SafeCopyFor returns the safe copy kept for the mail with this key, or
// ErrNotFound.
func (s *Store) SafeCopyFor(ctx context.Context, key string) (SafeCopy, error) {
	c, err := scanSafe(s.db.QueryRowContext(ctx, `SELECT `+safeCols+` FROM safe_copies WHERE mail_key = ?`, s.safeKey(key)))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// SafeCopyByID returns one safe copy, or ErrNotFound.
func (s *Store) SafeCopyByID(ctx context.Context, id string) (SafeCopy, error) {
	c, err := scanSafe(s.db.QueryRowContext(ctx, `SELECT `+safeCols+` FROM safe_copies WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// SafeFits reports whether a new copy of size bytes fits under maxBytes for
// all copies together, and within the share of the other side's domain.
// A domain's share is as much as is still free, as in the quarantine
// (fits), so one sender can't fill the folder.
func (s *Store) SafeFits(ctx context.Context, other string, size, maxBytes int64) (bool, error) {
	var bytes, own int64
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(sum(size), 0), coalesce(sum(CASE WHEN domain_key = ? THEN size END), 0) FROM safe_copies`,
		s.shareKey(other)).Scan(&bytes, &own)
	if err != nil {
		return false, err
	}
	return own+size <= maxBytes-bytes, nil
}

// AddSafeCopy records a new safe copy for the mail with this key. other is
// the address on the other side, for the domain share. c.Created, when set,
// is the time inside the sealed file, so the row ages with the file.
// ErrDuplicate means a copy for the key is there already.
func (s *Store) AddSafeCopy(ctx context.Context, key, other string, c SafeCopy) error {
	t := now()
	created := t
	if !c.Created.IsZero() {
		created = c.Created.UTC().Format(stamp)
	}
	next := ""
	if !c.PostNext.IsZero() {
		next = c.PostNext.UTC().Format(stamp)
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO safe_copies (id, mail_key, domain_key, kind, reason, size, tries, post, post_tries, post_next, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, 0, ?, ?, ?)`, c.ID, s.safeKey(key), s.shareKey(other), c.Kind, c.Reason, c.Size, c.Post, next, created, t)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrDuplicate
	}
	return nil
}

// TouchSafeCopy counts one more failed send of the mail a copy keeps, with
// the reason it gives now and the size of the file when it was written
// again.
func (s *Store) TouchSafeCopy(ctx context.Context, id, reason string, size int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET reason = ?, size = ?, tries = tries + 1, updated_at = ? WHERE id = ?`, reason, size, now(), id)
	return err
}

// SafeCopies lists the safe copies, newest first.
func (s *Store) SafeCopies(ctx context.Context, limit int) ([]SafeCopy, error) {
	return s.safeList(ctx, `SELECT `+safeCols+` FROM safe_copies ORDER BY created_at DESC, id LIMIT ?`, limit)
}

// SafeCopiesBefore lists the safe copies made before t, for the cleanup.
func (s *Store) SafeCopiesBefore(ctx context.Context, t time.Time, limit int) ([]SafeCopy, error) {
	return s.safeList(ctx, `SELECT `+safeCols+` FROM safe_copies WHERE created_at < ? ORDER BY created_at LIMIT ?`, t.UTC().Format(stamp), limit)
}

// DueSafePosts lists the copies whose post to the owner's endpoint is due.
func (s *Store) DueSafePosts(ctx context.Context, t time.Time, limit int) ([]SafeCopy, error) {
	return s.safeList(ctx, `SELECT `+safeCols+` FROM safe_copies WHERE post = ? AND post_next <= ? ORDER BY post_next LIMIT ?`, SafePostPending, t.UTC().Format(stamp), limit)
}

func (s *Store) safeList(ctx context.Context, q string, args ...any) ([]SafeCopy, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SafeCopy
	for rows.Next() {
		c, err := scanSafe(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetSafePost records the state of a copy's post to the owner's endpoint.
func (s *Store) SetSafePost(ctx context.Context, id, state string, tries int, next time.Time) error {
	n := ""
	if !next.IsZero() {
		n = next.UTC().Format(stamp)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET post = ?, post_tries = ?, post_next = ? WHERE id = ?`, state, tries, n, id)
	return err
}

// DropSafeCopy removes the index row of a copy.
func (s *Store) DropSafeCopy(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM safe_copies WHERE id = ?`, id)
	return err
}

// SafeLocalGone records that a copy's file is no longer on this server,
// after it was posted with ALIASZERO_SAFE_COPY=post, so it no longer counts
// toward the folder's size.
func (s *Store) SafeLocalGone(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET size = 0 WHERE id = ?`, id)
	return err
}

// SafeTotals returns how many copies there are, the bytes their files take
// on this server and when the oldest was made.
func (s *Store) SafeTotals(ctx context.Context) (n int, bytes int64, oldest time.Time, err error) {
	var o sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(size), 0), min(created_at) FROM safe_copies`).Scan(&n, &bytes, &o)
	if o.Valid {
		oldest = parseTime(o.String)
	}
	return n, bytes, oldest, err
}
