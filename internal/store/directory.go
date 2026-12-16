package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// The directory holds the domains and support addresses added while the
// service runs, on top of the ones in the settings file. Every value is
// sealed, and each change raises a revision number so a running relay can
// tell, with one cheap read, that it must load the directory again.

// SupportAddress is a support address kept in the database.
type SupportAddress struct {
	Addr   string   // lower case
	Name   string   // the name customers see, may be empty
	Owners []string // its own mailboxes, lower case; empty means the shared ones
}

// ErrInUse is returned when a domain still has support addresses on it.
var ErrInUse = errors.New("still in use")

func (s *Store) domainKey(d string) string  { return s.seal.Index("domain", d) }
func (s *Store) addressKey(a string) string { return s.seal.Index("address", a) }

func clean(v string) string { return strings.ToLower(strings.TrimSpace(v)) }

func (s *Store) bump(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO directory_rev (id, rev) VALUES (1, 1) ON CONFLICT(id) DO UPDATE SET rev = rev + 1`)
	return err
}

// DirectoryRev is the revision of the directory. It is 0 until the first
// change.
func (s *Store) DirectoryRev(ctx context.Context) (int64, error) {
	var rev int64
	err := s.db.QueryRowContext(ctx, `SELECT rev FROM directory_rev WHERE id = 1`).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return rev, err
}

// change runs f in a transaction and raises the revision when f changed a
// row.
func (s *Store) change(ctx context.Context, f func(tx *sql.Tx) (bool, error)) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	changed, err := f(tx)
	if err != nil || !changed {
		return false, err
	}
	if err := s.bump(ctx, tx); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// AddDomain keeps a domain. It reports false when the domain was there.
func (s *Store) AddDomain(ctx context.Context, domain string) (bool, error) {
	domain = clean(domain)
	key := s.domainKey(domain)
	return s.change(ctx, func(tx *sql.Tx) (bool, error) {
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO domains (domain_key, name, created_at) VALUES (?, ?, ?)`,
			key, s.seal.Seal(domain, "domain:"+key), now())
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	})
}

// RemoveDomain forgets a domain. It refuses with ErrInUse while a support
// address in the database is on it, and reports false when the domain was
// not there.
func (s *Store) RemoveDomain(ctx context.Context, domain string) (bool, error) {
	domain = clean(domain)
	addrs, err := s.SupportAddresses(ctx)
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		if strings.HasSuffix(a.Addr, "@"+domain) {
			return false, ErrInUse
		}
	}
	return s.change(ctx, func(tx *sql.Tx) (bool, error) {
		res, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE domain_key = ?`, s.domainKey(domain))
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	})
}

// Domains lists the domains in the database, in the order they were added.
func (s *Store) Domains(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT domain_key, name FROM domains ORDER BY created_at, rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var key, sealed string
		if err := rows.Scan(&key, &sealed); err != nil {
			return nil, err
		}
		d, err := s.seal.Open(sealed, "domain:"+key)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PutSupportAddress adds a support address, or changes the name and the
// mailboxes of one that is there. It reports whether anything changed.
func (s *Store) PutSupportAddress(ctx context.Context, a SupportAddress) (bool, error) {
	addr := clean(a.Addr)
	key := s.addressKey(addr)
	owners := make([]string, 0, len(a.Owners))
	for _, o := range a.Owners {
		if o = clean(o); o != "" {
			owners = append(owners, o)
		}
	}
	name := strings.TrimSpace(a.Name)
	old, err := s.supportAddress(ctx, key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return false, err
	}
	if err == nil && old.Name == name && strings.Join(old.Owners, ",") == strings.Join(owners, ",") {
		return false, nil
	}
	return s.change(ctx, func(tx *sql.Tx) (bool, error) {
		_, err := tx.ExecContext(ctx, `INSERT INTO support_addresses (addr_key, addr, name, owners, created_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(addr_key) DO UPDATE SET name = excluded.name, owners = excluded.owners`,
			key, s.seal.Seal(addr, "address:"+key+":addr"), s.seal.Seal(name, "address:"+key+":name"),
			s.seal.Seal(strings.Join(owners, ","), "address:"+key+":owners"), now())
		return err == nil, err
	})
}

// RemoveSupportAddress forgets a support address. It reports false when the
// address was not there.
func (s *Store) RemoveSupportAddress(ctx context.Context, addr string) (bool, error) {
	key := s.addressKey(clean(addr))
	return s.change(ctx, func(tx *sql.Tx) (bool, error) {
		res, err := tx.ExecContext(ctx, `DELETE FROM support_addresses WHERE addr_key = ?`, key)
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	})
}

func (s *Store) supportAddress(ctx context.Context, key string) (SupportAddress, error) {
	var addr, name, owners string
	err := s.db.QueryRowContext(ctx, `SELECT addr, name, owners FROM support_addresses WHERE addr_key = ?`, key).Scan(&addr, &name, &owners)
	if errors.Is(err, sql.ErrNoRows) {
		return SupportAddress{}, ErrNotFound
	}
	if err != nil {
		return SupportAddress{}, err
	}
	return s.openAddress(key, addr, name, owners)
}

func (s *Store) openAddress(key, addr, name, owners string) (SupportAddress, error) {
	var out SupportAddress
	var err error
	if out.Addr, err = s.seal.Open(addr, "address:"+key+":addr"); err != nil {
		return out, err
	}
	if out.Name, err = s.seal.Open(name, "address:"+key+":name"); err != nil {
		return out, err
	}
	o, err := s.seal.Open(owners, "address:"+key+":owners")
	if err != nil {
		return out, err
	}
	if o != "" {
		out.Owners = strings.Split(o, ",")
	}
	return out, nil
}

// SupportAddresses lists the support addresses in the database, in the
// order they were added.
func (s *Store) SupportAddresses(ctx context.Context) ([]SupportAddress, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT addr_key, addr, name, owners FROM support_addresses ORDER BY created_at, rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SupportAddress
	for rows.Next() {
		var key, addr, name, owners string
		if err := rows.Scan(&key, &addr, &name, &owners); err != nil {
			return nil, err
		}
		a, err := s.openAddress(key, addr, name, owners)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
