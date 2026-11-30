// Package store keeps conversations in SQLite: which customer and support
// address each reply token stands for, and which message ids belong to it.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Thread is one conversation between a customer and a support address.
type Thread struct {
	Token        string
	Alias        string // the support address, as a full "Name <addr>" value
	CustomerName string
	CustomerAddr string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// ErrNotFound means no row matched.
var ErrNotFound = errors.New("not found")

// Store is the SQLite database.
type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS threads (
	token TEXT PRIMARY KEY,
	alias TEXT NOT NULL,
	customer_name TEXT NOT NULL,
	customer_addr TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
	message_id TEXT PRIMARY KEY,
	outward_id TEXT NOT NULL,
	token TEXT NOT NULL REFERENCES threads(token) ON DELETE CASCADE,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_outward ON messages(outward_id);
CREATE INDEX IF NOT EXISTS messages_token ON messages(token, created_at);
`

// Open opens or creates the database at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// stamp sorts as text, unlike RFC3339Nano, which trims trailing zeros.
const stamp = "2006-01-02T15:04:05.000000000Z"

func now() string { return time.Now().UTC().Format(stamp) }

func parseTime(v string) time.Time {
	t, _ := time.Parse(stamp, v)
	return t
}

// CreateThread stores a new conversation.
func (s *Store) CreateThread(ctx context.Context, t Thread) error {
	n := now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO threads (token, alias, customer_name, customer_addr, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.Token, t.Alias, t.CustomerName, t.CustomerAddr, n, n)
	return err
}

// Thread loads a conversation by its reply token.
func (s *Store) Thread(ctx context.Context, token string) (Thread, error) {
	var t Thread
	var c, u string
	err := s.db.QueryRowContext(ctx, `SELECT token, alias, customer_name, customer_addr, created_at, updated_at FROM threads WHERE token = ?`, token).
		Scan(&t.Token, &t.Alias, &t.CustomerName, &t.CustomerAddr, &c, &u)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	t.CreatedAt, t.UpdatedAt = parseTime(c), parseTime(u)
	return t, err
}

// Touch marks a conversation as active, which keeps it from being pruned.
func (s *Store) Touch(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE threads SET updated_at = ? WHERE token = ?`, now(), token)
	return err
}

// AddMessage records a message of a conversation. messageID is the id the
// message arrived with, outwardID the id the customer sees, which differs
// only for the owner's replies.
func (s *Store) AddMessage(ctx context.Context, token, messageID, outwardID string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO messages (message_id, outward_id, token, created_at) VALUES (?, ?, ?, ?)`,
		messageID, outwardID, token, now())
	return err
}

// Lookup finds the conversation and outward id of a message id, matching
// either the id it arrived with or the id the customer saw.
func (s *Store) Lookup(ctx context.Context, id string) (token, outwardID string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT token, outward_id FROM messages WHERE message_id = ? OR outward_id = ? LIMIT 1`, id, id).Scan(&token, &outwardID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return token, outwardID, err
}

// LatestThread is the most recently active conversation between a support
// address and a customer.
func (s *Store) LatestThread(ctx context.Context, alias, customerAddr string) (string, error) {
	var token string
	err := s.db.QueryRowContext(ctx, `SELECT token FROM threads WHERE alias = ? AND customer_addr = ? ORDER BY updated_at DESC, rowid DESC LIMIT 1`,
		alias, strings.ToLower(customerAddr)).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return token, err
}

// LastOutwardID is the newest id of a conversation as the customer sees it.
func (s *Store) LastOutwardID(ctx context.Context, token string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT outward_id FROM messages WHERE token = ? ORDER BY rowid DESC LIMIT 1`, token).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// Prune deletes conversations idle for longer than keep, and returns how many.
func (s *Store) Prune(ctx context.Context, keep time.Duration) (int64, error) {
	cut := time.Now().UTC().Add(-keep).Format(stamp)
	res, err := s.db.ExecContext(ctx, `DELETE FROM threads WHERE updated_at < ?`, cut)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
