package store

import (
	"context"
	"strings"
)

// provenID is the blind index of a conversation and a sender address.
func (s *Store) provenID(token, addr string) string {
	return s.seal.Index("proven", s.threadID(token)+" "+lowerASCII(strings.TrimSpace(addr)))
}

// MarkProvenSender notes that mail from addr in the conversation token
// proved its From: DMARC passed, or a DKIM signature aligned with the From
// domain passed. Only a blind index is kept, never the address.
func (s *Store) MarkProvenSender(ctx context.Context, token, addr string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO thread_proven (id, thread_id, created_at) VALUES (?, ?, ?)`,
		s.provenID(token, addr), s.threadID(token), now())
	return err
}

// ProvenSender reports whether MarkProvenSender noted addr in the
// conversation token.
func (s *Store) ProvenSender(ctx context.Context, token, addr string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM thread_proven WHERE id = ?`, s.provenID(token, addr)).Scan(&n)
	return n > 0, err
}
