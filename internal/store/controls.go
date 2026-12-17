package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Alias states. An address with no state is on.
const (
	AliasOn       = ""         // mail is forwarded as usual
	AliasPaused   = "paused"   // mail is held for the owner to release or drop
	AliasDisabled = "disabled" // mail is refused, so the sender gets a bounce
)

// AliasStateEntry is one support address that is not simply on.
type AliasStateEntry struct {
	Alias string
	State string
	Since time.Time
}

// SetAliasState sets the state of a support address. AliasOn removes any
// state, so the address forwards again.
func (s *Store) SetAliasState(ctx context.Context, alias, state string) error {
	alias = strings.ToLower(strings.TrimSpace(alias))
	switch state {
	case AliasOn:
		_, err := s.db.ExecContext(ctx, `DELETE FROM alias_state WHERE alias = ?`, alias)
		return err
	case AliasPaused, AliasDisabled:
		_, err := s.db.ExecContext(ctx, `INSERT INTO alias_state (alias, state, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(alias) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`, alias, state, now())
		return err
	}
	return errors.New("store: unknown alias state " + state)
}

// AliasState returns the state of a support address, AliasOn when it has
// none.
func (s *Store) AliasState(ctx context.Context, alias string) (string, error) {
	var state string
	err := s.db.QueryRowContext(ctx, `SELECT state FROM alias_state WHERE alias = ?`, strings.ToLower(strings.TrimSpace(alias))).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return AliasOn, nil
	}
	return state, err
}

// ListAliasStates lists the support addresses that are paused or disabled.
func (s *Store) ListAliasStates(ctx context.Context) ([]AliasStateEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT alias, state, updated_at FROM alias_state ORDER BY alias`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AliasStateEntry
	for rows.Next() {
		var e AliasStateEntry
		var at string
		if err := rows.Scan(&e.Alias, &e.State, &at); err != nil {
			return nil, err
		}
		e.Since = parseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Block is one blocked sender: a whole address, or "@" and a domain.
type Block struct {
	Sender string
	Hits   int
	Since  time.Time
}

// NormalizeBlock returns the form a block is kept in: a lower case address,
// or "@" and a lower case domain. It returns "" for anything else.
func NormalizeBlock(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	local, domain, ok := strings.Cut(v, "@")
	if !ok || domain == "" || strings.ContainsAny(domain, "@ \t<>") || strings.ContainsAny(local, " \t<>") || !strings.Contains(domain, ".") {
		return ""
	}
	return v
}

func (s *Store) blockKey(v string) string { return s.seal.Index("blocked", v) }

// AddBlock blocks a sender address or a whole domain written as @domain. It
// reports whether the entry is new.
func (s *Store) AddBlock(ctx context.Context, sender string) (bool, error) {
	v := NormalizeBlock(sender)
	if v == "" {
		return false, errors.New("store: a block is an address or @domain")
	}
	k := s.blockKey(v)
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO blocked (sender_key, sender, created_at) VALUES (?, ?, ?)`,
		k, s.seal.Seal(v, "blocked:"+k), now())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RemoveBlock lifts a block. It reports whether there was one.
func (s *Store) RemoveBlock(ctx context.Context, sender string) (bool, error) {
	v := NormalizeBlock(sender)
	if v == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM blocked WHERE sender_key = ?`, s.blockKey(v))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// IsBlocked reports whether any of the addresses is blocked, by itself or by
// its domain. A match is counted on its entry.
func (s *Store) IsBlocked(ctx context.Context, addrs ...string) (bool, error) {
	for _, a := range addrs {
		a = strings.ToLower(strings.TrimSpace(a))
		at := strings.LastIndex(a, "@")
		if at <= 0 || at == len(a)-1 {
			continue
		}
		for _, v := range []string{a, a[at:]} {
			res, err := s.db.ExecContext(ctx, `UPDATE blocked SET hits = hits + 1 WHERE sender_key = ?`, s.blockKey(v))
			if err != nil {
				return false, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

// ListBlocks lists every blocked sender, oldest first.
func (s *Store) ListBlocks(ctx context.Context) ([]Block, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT sender_key, sender, hits, created_at FROM blocked ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Block
	for rows.Next() {
		var k, sealed, at string
		var b Block
		if err := rows.Scan(&k, &sealed, &b.Hits, &at); err != nil {
			return nil, err
		}
		if b.Sender, err = s.seal.Open(sealed, "blocked:"+k); err != nil {
			return nil, err
		}
		b.Since = parseTime(at)
		out = append(out, b)
	}
	return out, rows.Err()
}
