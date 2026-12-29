package store

import (
	"context"
	"strings"
)

func (s *Store) ccID(token, addr string) string {
	return s.seal.Index("cc", s.threadID(token)+" "+lowerASCII(strings.TrimSpace(addr)))
}

// AddThreadCc keeps more people of a conversation, the ones the customer
// wrote to besides the support address, so the owner's replies reach them
// too. It stops once the conversation has max of them, and returns how many
// it added.
func (s *Store) AddThreadCc(ctx context.Context, token string, addrs []string, max int) (int, error) {
	tid := s.threadID(token)
	var have int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM thread_cc WHERE thread_id = ?`, tid).Scan(&have); err != nil {
		return 0, err
	}
	added := 0
	for _, a := range addrs {
		if have >= max {
			break
		}
		a = lowerASCII(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		id := s.ccID(token, a)
		res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO thread_cc (id, thread_id, addr, created_at) VALUES (?, ?, ?, ?)`,
			id, tid, s.seal.Seal(a, "cc:"+id), now())
		if err != nil {
			return added, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			have++
			added++
		}
	}
	return added, nil
}

// ThreadCc lists the other people of a conversation, in the order they
// joined.
func (s *Store) ThreadCc(ctx context.Context, token string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, addr FROM thread_cc WHERE thread_id = ? ORDER BY created_at, rowid`, s.threadID(token))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, sealed string
		if err := rows.Scan(&id, &sealed); err != nil {
			return nil, err
		}
		a, err := s.seal.Open(sealed, "cc:"+id)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// InThreadCc reports whether addr is one of the other people of a
// conversation.
func (s *Store) InThreadCc(ctx context.Context, token, addr string) (bool, error) {
	ids := []string{s.ccID(token, addr)}
	// Rows written by 2.2.2 and older are indexed with Unicode lower case.
	// The two differ only for an address with capitals outside ASCII.
	if old := s.seal.Index("cc", s.threadID(token)+" "+strings.ToLower(strings.TrimSpace(addr))); old != ids[0] {
		ids = append(ids, old)
	}
	for _, id := range ids {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM thread_cc WHERE id = ?`, id).Scan(&n); err != nil || n > 0 {
			return n > 0, err
		}
	}
	return false, nil
}
