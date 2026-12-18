package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/mtasts"
)

// MTA-STS policies are kept until their max_age runs out (RFC 8461
// sections 3.2 and 3.3), across restarts. A policy cached only in memory would be lost on a
// restart, and an attacker who then strips the _mta-sts TXT record could
// downgrade delivery to the domain. The domain and the policy are sealed,
// since the list says who the owner writes to.

type cachedPolicy struct {
	ID     string
	Mode   string
	MX     []string
	MaxAge int64 // seconds
}

func (s *Store) mtastsID(domain string) string { return s.seal.Index("mtasts", domain) }

// MTASTSPolicy returns the cached policy for domain and the id of the
// _mta-sts record it came with. ok is false when none is cached or it has
// run out.
func (s *Store) MTASTSPolicy(ctx context.Context, domain string) (id string, p mtasts.Policy, expires time.Time, ok bool, err error) {
	key := s.mtastsID(domain)
	var sealed, exp string
	err = s.db.QueryRowContext(ctx, `SELECT policy, expires FROM mtasts_cache WHERE id = ? AND expires > ?`,
		key, time.Now().UTC().Format(stamp)).Scan(&sealed, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", mtasts.Policy{}, time.Time{}, false, nil
	}
	if err != nil {
		return "", mtasts.Policy{}, time.Time{}, false, err
	}
	plain, err := s.seal.Open(sealed, "mtasts:"+key)
	if err != nil {
		return "", mtasts.Policy{}, time.Time{}, false, err
	}
	var c cachedPolicy
	if err := json.Unmarshal([]byte(plain), &c); err != nil {
		return "", mtasts.Policy{}, time.Time{}, false, err
	}
	if expires, err = time.Parse(stamp, exp); err != nil {
		return "", mtasts.Policy{}, time.Time{}, false, err
	}
	return c.ID, mtasts.Policy{Mode: c.Mode, MX: c.MX, MaxAge: time.Duration(c.MaxAge) * time.Second}, expires, true, nil
}

// SaveMTASTSPolicy stores the policy fetched for domain and drops cached
// policies that have run out.
func (s *Store) SaveMTASTSPolicy(ctx context.Context, domain, id string, p mtasts.Policy, expires time.Time) error {
	b, err := json.Marshal(cachedPolicy{ID: id, Mode: p.Mode, MX: p.MX, MaxAge: int64(p.MaxAge / time.Second)})
	if err != nil {
		return err
	}
	key := s.mtastsID(domain)
	now := time.Now().UTC().Format(stamp)
	if _, err := s.db.ExecContext(ctx, `DELETE FROM mtasts_cache WHERE expires <= ?`, now); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO mtasts_cache (id, policy, expires) VALUES (?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET policy = excluded.policy, expires = excluded.expires`,
		key, s.seal.Seal(string(b), "mtasts:"+key), expires.UTC().Format(stamp))
	return err
}
