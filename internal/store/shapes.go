package store

import (
	"context"
	"encoding/json"
	"time"
)

// Shapes returns the last mails as rows of numbers, oldest first, and
// whether one of them came from the domain with this key. A row holds counts
// such as how many links a mail had. It names nobody.
func (s *Store) Shapes(ctx context.Context, domainKey string, limit int) ([][]float64, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT domain_key, shape FROM (SELECT id, domain_key, shape FROM mail_shapes ORDER BY id DESC LIMIT ?) ORDER BY id`, limit)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out [][]float64
	known := false
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, false, err
		}
		var f []float64
		if json.Unmarshal([]byte(v), &f) != nil {
			continue
		}
		known = known || k == domainKey
		out = append(out, f)
	}
	return out, known, rows.Err()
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
