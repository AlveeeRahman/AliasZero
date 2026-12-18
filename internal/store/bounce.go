package store

import (
	"context"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"strings"
)

var bounceEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func (s *Store) bounceID(bounce string) string {
	return s.seal.Index("bounce-token", strings.ToLower(bounce))
}

// BounceToken returns the token of a conversation's bounce address. It is
// derived from the reply token with the data key, so it is the same every
// time and tells nothing about the reply token, and it opens nothing but
// bounce handling. The first call records it, so BounceThread can find the
// conversation again. It is 100 bits in lower-case base32, like a reply
// token.
func (s *Store) BounceToken(ctx context.Context, token string) (string, error) {
	sum, err := hex.DecodeString(s.seal.Index("bounce-of", strings.ToLower(token)))
	if err != nil {
		return "", err
	}
	bounce := bounceEnc.EncodeToString(sum[:13])[:20]
	tid := s.threadID(token)
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO bounce_tokens (id, thread_id, created_at) SELECT ?, id, ? FROM threads WHERE id = ?`, s.bounceID(bounce), now(), tid)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var have string
		err := s.db.QueryRowContext(ctx, `SELECT thread_id FROM bounce_tokens WHERE id = ?`, s.bounceID(bounce)).Scan(&have)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		if have != tid {
			return "", errors.New("store: bounce token already belongs to another conversation")
		}
	}
	return bounce, nil
}

// BounceThread finds the conversation of a bounce token.
func (s *Store) BounceThread(ctx context.Context, bounce string) (Thread, error) {
	t, err := s.scanThread(s.db.QueryRowContext(ctx, `SELECT `+threadCols+` FROM threads t JOIN bounce_tokens b ON b.thread_id = t.id WHERE b.id = ?`, s.bounceID(bounce)))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}
