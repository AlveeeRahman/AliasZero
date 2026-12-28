package store

import (
	"context"
	"encoding/json"
	"time"
)

// Shape is one remembered mail: counts such as how many links it had, and a
// blind key that is the same for all mail of one sender. It names nobody.
type Shape struct {
	Sender string
	Row    []float64
}

// Shapes returns the last mails, oldest first.
func (s *Store) Shapes(ctx context.Context, limit int) ([]Shape, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT domain_key, shape FROM (SELECT id, domain_key, shape FROM mail_shapes ORDER BY id DESC LIMIT ?) ORDER BY id`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Shape
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		var f []float64
		if json.Unmarshal([]byte(v), &f) == nil {
			out = append(out, Shape{k, f})
		}
	}
	return out, rows.Err()
}

// AddShape remembers one mail. It keeps at most window rows, at most
// perDomain of them from one domain, and none from before oldest.
func (s *Store) AddShape(ctx context.Context, domainKey string, row []float64, window, perDomain int, oldest time.Time) error {
	v, err := json.Marshal(row)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mail_shapes (domain_key, shape, created_at) VALUES (?, ?, ?)`, []any{domainKey, string(v), now()}},
		{`DELETE FROM mail_shapes WHERE domain_key = ? AND id NOT IN (SELECT id FROM mail_shapes WHERE domain_key = ? ORDER BY id DESC LIMIT ?)`, []any{domainKey, domainKey, perDomain}},
		{`DELETE FROM mail_shapes WHERE id NOT IN (SELECT id FROM mail_shapes ORDER BY id DESC LIMIT ?)`, []any{window}},
		{`DELETE FROM mail_shapes WHERE created_at < ?`, []any{oldest.UTC().Format(stamp)}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// QuarantineID finds a held mail by the key it was held under.
func (s *Store) QuarantineID(ctx context.Context, mailID string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM quarantine WHERE mail_key = ?`, s.msgKey(mailID)).Scan(&id)
	return id, err
}

// AlarmLevel is the level AddShape's caller last set, or start.
func (s *Store) AlarmLevel(ctx context.Context, start float64) float64 {
	v := start
	if err := s.db.QueryRowContext(ctx, `SELECT level FROM mail_alarm WHERE id = 1`).Scan(&v); err != nil {
		return start
	}
	return v
}

// SetAlarmLevel stores the level for the next mail.
func (s *Store) SetAlarmLevel(ctx context.Context, v float64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO mail_alarm (id, level) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET level = excluded.level`, v)
	return err
}

// RoomJob is a kept mail whose documents wait for the scan room.
type RoomJob struct {
	ID    string // the quarantine id
	Tries int
}

// AddRoomJob queues a kept mail once.
func (s *Store) AddRoomJob(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO room_jobs (quarantine_id) VALUES (?)`, id)
	return err
}

// RoomJobs lists what waits, and forgets mails that are no longer kept.
func (s *Store) RoomJobs(ctx context.Context) ([]RoomJob, error) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM room_jobs WHERE quarantine_id NOT IN (SELECT id FROM quarantine)`); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT quarantine_id, tries FROM room_jobs ORDER BY tries, rowid LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RoomJob
	for rows.Next() {
		var j RoomJob
		if err := rows.Scan(&j.ID, &j.Tries); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// RoomJobTried counts a try. RoomJobDone takes the mail off the list.
func (s *Store) RoomJobTried(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE room_jobs SET tries = tries + 1 WHERE quarantine_id = ?`, id)
	return err
}

func (s *Store) RoomJobDone(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM room_jobs WHERE quarantine_id = ?`, id)
	return err
}

// ShapesSince counts the mails remembered since t.
func (s *Store) ShapesSince(ctx context.Context, t time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM mail_shapes WHERE created_at >= ?`, t.UTC().Format(stamp)).Scan(&n)
	return n, err
}
