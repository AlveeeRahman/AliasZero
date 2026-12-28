package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// QuarantineKeep is how long a held mail is kept before Prune deletes it.
const QuarantineKeep = 30 * 24 * time.Hour

// The quarantine holds at most QuarantineMaxMails mails waiting for a
// decision, taking up at most QuarantineMaxBytes, so mail that is held
// rather than forwarded can't fill the disk. Released mail doesn't count.
const (
	QuarantineMaxMails = 1000
	QuarantineMaxBytes = 1 << 30
)

// ErrQuarantineFull is returned by Quarantine when the quarantine is at its
// cap. The relay then asks the sending server to try again later, so the
// mail waits there and nothing is lost.
var ErrQuarantineFull = errors.New("quarantine full")

// Held is one customer mail the relay kept back instead of forwarding.
type Held struct {
	ID       string
	Alias    string // the support address it was sent to
	EnvFrom  string
	Sender   string // the From address, which the sender's domain did not vouch for
	Raw      []byte // empty in ListQuarantine
	Reason   string
	Released bool
	At       time.Time
}

func (s *Store) quarantineAD(id, col string) string { return "quarantine:" + id + ":" + col }

// Quarantine keeps a mail back. mailID is its Message-ID, or another key
// that is the same on every delivery of the mail. It reports false, and
// keeps nothing, when the same mail is already held.
func (s *Store) Quarantine(ctx context.Context, mailID string, h Held) (string, bool, error) {
	key := s.msgKey(mailID)
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM quarantine WHERE mail_key = ?`, key).Scan(&n); err != nil {
		return "", false, err
	}
	if n > 0 {
		return "", false, nil
	}
	var waiting int
	var size int64
	// Originals the mail shield keeps have a limit of their own, so a full
	// keep folder never holds up the mail that waits for a decision.
	if err := s.db.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(length(raw)), 0) FROM quarantine WHERE released = 0 AND reason != 'shield'`).Scan(&waiting, &size); err != nil {
		return "", false, err
	}
	if h.Reason != "shield" && (waiting >= QuarantineMaxMails || size+int64(len(h.Raw)) > QuarantineMaxBytes) {
		return "", false, ErrQuarantineFull
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", false, err
	}
	id := hex.EncodeToString(b)
	_, err := s.db.ExecContext(ctx, `INSERT INTO quarantine (id, mail_key, alias, env_from, sender, raw, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, key, strings.ToLower(h.Alias),
		s.seal.Seal(h.EnvFrom, s.quarantineAD(id, "env_from")),
		s.seal.Seal(h.Sender, s.quarantineAD(id, "sender")),
		s.seal.Seal(string(h.Raw), s.quarantineAD(id, "raw")),
		h.Reason, now())
	return id, err == nil, err
}

// Quarantined loads a held mail, or ErrNotFound.
func (s *Store) Quarantined(ctx context.Context, id string) (Held, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	var h Held
	var env, sender, raw, at string
	err := s.db.QueryRowContext(ctx, `SELECT id, alias, env_from, sender, raw, reason, created_at FROM quarantine WHERE id = ?`, id).
		Scan(&h.ID, &h.Alias, &env, &sender, &raw, &h.Reason, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return h, ErrNotFound
	}
	if err != nil {
		return h, err
	}
	h.At = parseTime(at)
	if h.EnvFrom, err = s.seal.Open(env, s.quarantineAD(id, "env_from")); err != nil {
		return h, err
	}
	if h.Sender, err = s.seal.Open(sender, s.quarantineAD(id, "sender")); err != nil {
		return h, err
	}
	r, err := s.seal.Open(raw, s.quarantineAD(id, "raw"))
	h.Raw = []byte(r)
	return h, err
}

// ListQuarantine lists held mail, oldest first, without the mail itself.
func (s *Store) ListQuarantine(ctx context.Context) ([]Held, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, alias, sender, reason, released, created_at FROM quarantine ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Held
	for rows.Next() {
		var h Held
		var sender, at string
		if err := rows.Scan(&h.ID, &h.Alias, &sender, &h.Reason, &h.Released, &at); err != nil {
			return nil, err
		}
		if h.Sender, err = s.seal.Open(sender, s.quarantineAD(h.ID, "sender")); err != nil {
			return nil, err
		}
		h.At = parseTime(at)
		out = append(out, h)
	}
	return out, rows.Err()
}

// DropQuarantine deletes a held mail. It reports whether one was there.
func (s *Store) DropQuarantine(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM quarantine WHERE id = ?`, strings.ToLower(strings.TrimSpace(id)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseQuarantine marks a held mail for the service to forward. It
// reports whether one was there.
func (s *Store) ReleaseQuarantine(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE quarantine SET released = 1 WHERE id = ?`, strings.ToLower(strings.TrimSpace(id)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// HoldAgain takes back the release of a held mail that could not be
// forwarded, so it stays on the list and is not tried again by itself.
func (s *Store) HoldAgain(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE quarantine SET released = 0 WHERE id = ?`, id)
	return err
}

// ReleasedQuarantine lists the ids of held mail the owner released.
func (s *Store) ReleasedQuarantine(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM quarantine WHERE released = 1 ORDER BY created_at, id LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// KeptBytes is how much the held mail of one reason takes up, sealed.
func (s *Store) KeptBytes(ctx context.Context, reason string) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(sum(length(raw)), 0) FROM quarantine WHERE reason = ?`, reason).Scan(&n)
	return n, err
}
