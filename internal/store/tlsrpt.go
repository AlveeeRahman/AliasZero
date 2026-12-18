package store

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/tlsrpt"
)

// TLS reporting counts (RFC 8460) are kept per UTC day until the day's
// report has gone out. The recipient domain and the session are sealed,
// since the list says who the owner writes to.

func (s *Store) tlsrptID(day string, sess []byte) string {
	return s.seal.Index("tlsrpt", day+"|"+string(sess))
}

// AddTLSSession counts one session on day (YYYY-MM-DD, UTC).
func (s *Store) AddTLSSession(ctx context.Context, day string, sess tlsrpt.Session) error {
	b, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	key := s.tlsrptID(day, b)
	_, err = s.db.ExecContext(ctx, `INSERT INTO tlsrpt_counts (id, day, session, n) VALUES (?, ?, ?, 1)
		ON CONFLICT(id) DO UPDATE SET n = n + 1`, key, day, s.seal.Seal(string(b), "tlsrpt:"+key))
	return err
}

// TLSCountsBefore returns the counts of every day before day.
func (s *Store) TLSCountsBefore(ctx context.Context, day string) ([]tlsrpt.Stored, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, day, session, n FROM tlsrpt_counts WHERE day < ? ORDER BY day`, day)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tlsrpt.Stored
	for rows.Next() {
		var st tlsrpt.Stored
		var sealed string
		if err := rows.Scan(&st.ID, &st.Day, &sealed, &st.N); err != nil {
			return nil, err
		}
		plain, err := s.seal.Open(sealed, "tlsrpt:"+st.ID)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(plain), &st.Session); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// DropTLSCounts removes counts once their report went out or gave up.
func (s *Store) DropTLSCounts(ctx context.Context, ids []string) error {
	for len(ids) > 0 {
		n := min(len(ids), 200)
		args := make([]any, n)
		for i, id := range ids[:n] {
			args[i] = id
		}
		q := `DELETE FROM tlsrpt_counts WHERE id IN (?` + strings.Repeat(",?", n-1) + `)`
		if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
			return err
		}
		ids = ids[n:]
	}
	return nil
}
