package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrWrongKey means the key ring does not open this database. Nothing was
// written: a server that started anyway would seal new rows with a key that
// cannot open the old ones.
var ErrWrongKey = errors.New("this data key does not open the database. Restore the right key, see docs/RECOVERY.md")

const keyCheckText = "aliaszero key check"

// sealedColumn is one sealed column, with the column that names its row and
// the additional data the value was sealed with.
type sealedColumn struct {
	table, idCol, col string
	ad                func(id string) string
}

var sealedColumns = []sealedColumn{
	{"threads", "id", "token", func(id string) string { return "thread:" + id + ":token" }},
	{"threads", "id", "customer_name", func(id string) string { return "thread:" + id + ":customer_name" }},
	{"threads", "id", "customer_addr", func(id string) string { return "thread:" + id + ":customer_addr" }},
	{"messages", "message_key", "outward_id", func(id string) string { return "message:" + id + ":outward_id" }},
	{"held_starts", "id", "owner", func(id string) string { return "held:" + id + ":owner" }},
	{"held_starts", "id", "customer", func(id string) string { return "held:" + id + ":customer" }},
	{"held_starts", "id", "rcpt", func(id string) string { return "held:" + id + ":rcpt" }},
	{"held_starts", "id", "raw", func(id string) string { return "held:" + id + ":raw" }},
	{"pgp_keys", "customer_key", "armored", func(id string) string { return "key:" + id }},
	{"suppressed", "addr_key", "addr", func(id string) string { return "suppressed:" + id }},
	{"quarantine", "id", "env_from", func(id string) string { return "quarantine:" + id + ":env_from" }},
	{"quarantine", "id", "sender", func(id string) string { return "quarantine:" + id + ":sender" }},
	{"quarantine", "id", "raw", func(id string) string { return "quarantine:" + id + ":raw" }},
	{"releases", "id", "owner", func(id string) string { return "release:" + id + ":owner" }},
	{"sending", "id", "token", func(id string) string { return "sending:" + id + ":token" }},
	{"sending", "id", "msg_id", func(id string) string { return "sending:" + id + ":msg_id" }},
	{"failures", "id", "rcpt", func(id string) string { return "failures:" + id + ":rcpt" }},
	{"failures", "id", "reason", func(id string) string { return "failures:" + id + ":reason" }},
	{"blocked", "sender_key", "sender", func(id string) string { return "blocked:" + id }},
	{"thread_cc", "id", "addr", func(id string) string { return "cc:" + id }},
	{"domains", "domain_key", "name", func(id string) string { return "domain:" + id }},
	{"support_addresses", "addr_key", "addr", func(id string) string { return "address:" + id + ":addr" }},
	{"support_addresses", "addr_key", "name", func(id string) string { return "address:" + id + ":name" }},
	{"support_addresses", "addr_key", "owners", func(id string) string { return "address:" + id + ":owners" }},
	{"relay_key", "id", "secret", func(string) string { return "relay-key" }},
	{"key_check", "id", "value", func(string) string { return "key-check" }},
}

// checkKey proves the key ring opens this database before anything is
// written. A database from before the check row existed is tested on one
// value of each sealed table first, so a wrong key never writes a check row.
func (s *Store) checkKey(ctx context.Context) error {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM key_check WHERE id = 1`).Scan(&v)
	if err == nil {
		if got, err := s.seal.Open(v, "key-check"); err != nil || got != keyCheckText {
			return fmt.Errorf("%w (%v)", ErrWrongKey, err)
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	for _, c := range sealedColumns {
		if c.table == "key_check" {
			continue
		}
		var id, val string
		q := fmt.Sprintf(`SELECT CAST(%s AS TEXT), %s FROM %s WHERE %s != '' LIMIT 1`, c.idCol, c.col, c.table, c.col)
		err := s.db.QueryRowContext(ctx, q).Scan(&id, &val)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := s.seal.Open(val, c.ad(id)); err != nil {
			return fmt.Errorf("%w (%v)", ErrWrongKey, err)
		}
	}
	// Two processes can open a database without a check row at the same
	// moment (the service and a command such as doctor). The first insert
	// wins, and every process then proves the stored row opens.
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO key_check (id, value) VALUES (1, ?)`, s.seal.Seal(keyCheckText, "key-check")); err != nil {
		return err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM key_check WHERE id = 1`).Scan(&v); err != nil {
		return err
	}
	if got, err := s.seal.Open(v, "key-check"); err != nil || got != keyCheckText {
		return fmt.Errorf("%w (%v)", ErrWrongKey, err)
	}
	return nil
}

// Reseal seals every value again with the newest key of the ring, inside one
// transaction. If it stops half way, nothing changed. It returns how many
// values were sealed again.
func (s *Store) Reseal(ctx context.Context) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n := 0
	for _, c := range sealedColumns {
		type row struct {
			rowid   int64
			id, val string
		}
		q := fmt.Sprintf(`SELECT rowid, CAST(%s AS TEXT), %s FROM %s WHERE %s != ''`, c.idCol, c.col, c.table, c.col)
		rows, err := tx.QueryContext(ctx, q)
		if err != nil {
			return 0, fmt.Errorf("%s.%s: %w", c.table, c.col, err)
		}
		var todo []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.rowid, &r.id, &r.val); err != nil {
				rows.Close()
				return 0, err
			}
			if !s.seal.Current(r.val) {
				todo = append(todo, r)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
		// rowid is the table's own index, so each update finds its row at once.
		up := fmt.Sprintf(`UPDATE %s SET %s = ? WHERE rowid = ?`, c.table, c.col)
		for _, r := range todo {
			pt, err := s.seal.Open(r.val, c.ad(r.id))
			if err != nil {
				return 0, fmt.Errorf("%s.%s row %s: %w", c.table, c.col, r.id, err)
			}
			if _, err := tx.ExecContext(ctx, up, s.seal.Seal(pt, c.ad(r.id)), r.rowid); err != nil {
				return 0, err
			}
			n++
		}
	}
	return n, tx.Commit()
}

// Stale counts values not yet sealed with the newest key of the ring.
func (s *Store) Stale(ctx context.Context) (int, error) {
	n := 0
	for _, c := range sealedColumns {
		q := fmt.Sprintf(`SELECT %s FROM %s WHERE %s != ''`, c.col, c.table, c.col)
		rows, err := s.db.QueryContext(ctx, q)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return 0, err
			}
			if !s.seal.Current(v) {
				n++
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// Snapshot writes a consistent copy of the database to path with SQLite's
// VACUUM INTO. The copy keeps every column sealed. path must not exist.
func (s *Store) Snapshot(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}
