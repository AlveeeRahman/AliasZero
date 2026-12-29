package mailhost

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store keeps customers, their domains and their mailboxes in a SQLite file
// of its own, apart from the relay's database. It holds no passwords: a
// customer's panel link is stored as a SHA-256 hash, and mailbox passwords
// go straight to the mail server.
type Store struct{ db *sql.DB }

// Customer is one person or business allowed to add domains.
type Customer struct {
	ID           int64
	Name         string
	MaxDomains   int
	MaxMailboxes int
	QuotaMB      int64
	CreatedAt    time.Time
}

// Domain is a customer's domain. Until ProvenAt is set it is only a claim:
// another customer may claim the same name, and whoever publishes their
// ownership record first wins it.
type Domain struct {
	ID          int64
	CustomerID  int64
	Name        string
	VerifyToken string
	BackendID   string // the mail server's id, set once ownership is proven
	CreatedAt   time.Time
	ProvenAt    time.Time
	VerifiedAt  time.Time
	// DNSCheckedAt is when the records of a ready domain were last checked,
	// by the daily recheck or by the customer. DNSMissing lists the required
	// records that check found missing or wrong, empty when all were there.
	DNSCheckedAt time.Time
	DNSMissing   []string
	// OwnerMissing counts the daily checks in a row that found the proven
	// owner's ownership record gone. LostAt is when the domain was released
	// for that reason, zero while it is held.
	OwnerMissing int
	LostAt       time.Time
	// AuthFailing counts the daily checks in a row that found the SPF or
	// DMARC record of a ready domain wrong or gone. HeldAt is when the
	// domain was held for that reason, zero while it isn't.
	AuthFailing int
	HeldAt      time.Time
}

// OwnerMissLimit is how many daily checks in a row must find a proven
// domain's ownership record gone before the domain is released. One check
// a day makes it about two weeks: long enough that a DNS outage, a DNS
// provider move or a record deleted by mistake is seen on the panel and in
// the log and put back, and short enough that a domain that has really
// changed hands is freed for its new owner. A lookup that fails counts for
// nothing, and a check that finds the record starts the count again.
const OwnerMissLimit = 14

// AuthFailLimit is how many daily checks in a row must find a ready
// domain's SPF or DMARC record wrong or gone before the domain is held. New
// mailboxes are refused from the first such check; the hold is what the
// operator's list and the customer's panel show after that, so a record
// that stays wrong is followed up. A lookup that fails counts for nothing,
// and a check that finds both records right lifts the hold.
const AuthFailLimit = 3

// ClaimTTL is how long an unproven domain claim is kept. After that it is
// dropped, so a name nobody can prove doesn't stay tied to an account.
const ClaimTTL = 7 * 24 * time.Hour

// Mailbox is a mailbox on a customer's domain.
type Mailbox struct {
	ID        int64
	DomainID  int64
	Local     string
	CreatedAt time.Time
}

var (
	// ErrNotFound means no row matched.
	ErrNotFound = errors.New("not found")
	// ErrTaken means the domain or mailbox already exists.
	ErrTaken = errors.New("already in use")
	// ErrLimit means the customer has reached their allowance.
	ErrLimit = errors.New("limit reached")
	// ErrHeld means another account has proven the domain.
	ErrHeld = errors.New("proven by another account")
)

const storeDomainsDDL = `CREATE TABLE IF NOT EXISTS domains (
	id INTEGER PRIMARY KEY,
	customer_id INTEGER NOT NULL REFERENCES customers(id),
	name TEXT NOT NULL,
	verify_token TEXT NOT NULL,
	backend_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL DEFAULT '',
	proven_at TEXT NOT NULL DEFAULT '',
	verified_at TEXT NOT NULL DEFAULT '',
	dns_checked_at TEXT NOT NULL DEFAULT '',
	dns_missing TEXT NOT NULL DEFAULT '',
	owner_missing INTEGER NOT NULL DEFAULT 0,
	lost_at TEXT NOT NULL DEFAULT '',
	auth_failing INTEGER NOT NULL DEFAULT 0,
	held_at TEXT NOT NULL DEFAULT '',
	UNIQUE(customer_id, name)
);`

const storeSchema = `
CREATE TABLE IF NOT EXISTS customers (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	token_hash TEXT NOT NULL UNIQUE,
	max_domains INTEGER NOT NULL,
	max_mailboxes INTEGER NOT NULL,
	quota_mb INTEGER NOT NULL,
	created_at TEXT NOT NULL
);
` + storeDomainsDDL + `
CREATE TABLE IF NOT EXISTS mailboxes (
	id INTEGER PRIMARY KEY,
	domain_id INTEGER NOT NULL REFERENCES domains(id),
	local TEXT NOT NULL,
	backend_id TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE(domain_id, local)
);
`

// A name is unique only among proven domains, so an unproven claim can't
// block the real owner.
const domainIndex = `CREATE UNIQUE INDEX IF NOT EXISTS domains_proven_name ON domains(name) WHERE proven_at <> '';`

// addRecheckColumns adds the daily DNS recheck's columns to a domains table
// made before they existed.
func addRecheckColumns(db *sql.DB) error {
	var ddl string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'domains'`).Scan(&ddl); err != nil {
		return err
	}
	if strings.Contains(ddl, "dns_checked_at") {
		return nil
	}
	for _, q := range []string{
		`ALTER TABLE domains ADD COLUMN dns_checked_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE domains ADD COLUMN dns_missing TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// addOwnerColumns adds the ownership recheck's columns to a domains table
// made before they existed.
func addOwnerColumns(db *sql.DB) error {
	var ddl string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'domains'`).Scan(&ddl); err != nil {
		return err
	}
	if strings.Contains(ddl, "owner_missing") {
		return nil
	}
	for _, q := range []string{
		`ALTER TABLE domains ADD COLUMN owner_missing INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE domains ADD COLUMN lost_at TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// addHoldColumns adds the SPF and DMARC hold's columns to a domains table
// made before they existed.
func addHoldColumns(db *sql.DB) error {
	var ddl string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'domains'`).Scan(&ddl); err != nil {
		return err
	}
	if strings.Contains(ddl, "auth_failing") {
		return nil
	}
	for _, q := range []string{
		`ALTER TABLE domains ADD COLUMN auth_failing INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE domains ADD COLUMN held_at TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// Before 2.2.0 the domains table made every name unique on its own, which
// let a claim nobody proved lock the name. migrateDomains rebuilds an old
// table in the new shape and counts every domain the mail server already
// has as proven.
func migrateDomains(db *sql.DB) error {
	var ddl string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'domains'`).Scan(&ddl); err != nil {
		return err
	}
	if strings.Contains(ddl, "proven_at") {
		return nil
	}
	if _, err := db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer db.Exec(`PRAGMA foreign_keys = ON`)
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(stamp)
	for _, q := range []string{
		strings.Replace(storeDomainsDDL, "domains (", "domains_new (", 1),
		`INSERT INTO domains_new (id, customer_id, name, verify_token, backend_id, created_at, proven_at, verified_at)
			SELECT id, customer_id, name, verify_token, backend_id, '` + now + `',
				CASE WHEN backend_id <> '' THEN '` + now + `' ELSE '' END, verified_at FROM domains`,
		`DROP TABLE domains`,
		`ALTER TABLE domains_new RENAME TO domains`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const stamp = time.RFC3339

// OpenStore opens or creates the mail hosting database.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(storeSchema); err != nil {
		db.Close()
		return nil, err
	}
	if err := migrateDomains(db); err != nil {
		db.Close()
		return nil, err
	}
	if err := addRecheckColumns(db); err != nil {
		db.Close()
		return nil, err
	}
	if err := addOwnerColumns(db); err != nil {
		db.Close()
		return nil, err
	}
	if err := addHoldColumns(db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(domainIndex); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func newToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// AddCustomer makes a customer and returns the secret for their panel link.
// The secret is shown once and only its hash is kept; AddCustomer again with
// the same name gives the customer a new link.
func (s *Store) AddCustomer(ctx context.Context, name string, maxDomains, maxMailboxes int, quotaMB int64) (string, error) {
	token := newToken(32)
	_, err := s.db.ExecContext(ctx, `INSERT INTO customers (name, token_hash, max_domains, max_mailboxes, quota_mb, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET token_hash = excluded.token_hash, max_domains = excluded.max_domains,
			max_mailboxes = excluded.max_mailboxes, quota_mb = excluded.quota_mb`,
		name, hashToken(token), maxDomains, maxMailboxes, quotaMB, time.Now().UTC().Format(stamp))
	if err != nil {
		return "", err
	}
	return token, nil
}

const customerCols = `id, name, max_domains, max_mailboxes, quota_mb, created_at`

func scanCustomer(sc interface{ Scan(...any) error }) (Customer, error) {
	var c Customer
	var created string
	if err := sc.Scan(&c.ID, &c.Name, &c.MaxDomains, &c.MaxMailboxes, &c.QuotaMB, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return c, ErrNotFound
		}
		return c, err
	}
	c.CreatedAt, _ = time.Parse(stamp, created)
	return c, nil
}

// CustomerByToken finds the customer a panel link belongs to.
func (s *Store) CustomerByToken(ctx context.Context, token string) (Customer, error) {
	if token == "" {
		return Customer{}, ErrNotFound
	}
	return scanCustomer(s.db.QueryRowContext(ctx, `SELECT `+customerCols+` FROM customers WHERE token_hash = ?`, hashToken(token)))
}

// Customers lists every customer.
func (s *Store) Customers(ctx context.Context) ([]Customer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+customerCols+` FROM customers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Customer
	for rows.Next() {
		c, err := scanCustomer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AddDomain records a claim on a domain for a customer, within their
// allowance, with a fresh ownership token. It returns ErrTaken when the
// customer already has the name, ErrLimit when the allowance is used up,
// and ErrHeld when another account has proven the name: such a claim could
// never be proven (see Prove), so it isn't saved and doesn't hold a slot of
// the allowance for ClaimTTL. A name another customer has only claimed is
// still recorded, and the first to publish their record wins it. The
// allowance is checked first, so a customer with no free slot learns
// nothing about other accounts' names.
func (s *Store) AddDomain(ctx context.Context, c Customer, name string) (Domain, error) {
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Domain{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE proven_at = '' AND lost_at = '' AND created_at <> '' AND created_at < ?
		AND id NOT IN (SELECT domain_id FROM mailboxes)`, now.Add(-ClaimTTL).Format(stamp)); err != nil {
		return Domain{}, err
	}
	var mine int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM domains WHERE customer_id = ? AND name = ?`, c.ID, name).Scan(&mine); err != nil {
		return Domain{}, err
	}
	if mine > 0 {
		return Domain{}, ErrTaken
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM domains WHERE customer_id = ?`, c.ID).Scan(&n); err != nil {
		return Domain{}, err
	}
	if n >= c.MaxDomains {
		return Domain{}, ErrLimit
	}
	if held, err := heldElsewhere(ctx, tx, name, c.ID); err != nil {
		return Domain{}, err
	} else if held {
		return Domain{}, ErrHeld
	}
	d := Domain{CustomerID: c.ID, Name: name, VerifyToken: newToken(18), CreatedAt: now.Truncate(time.Second)}
	res, err := tx.ExecContext(ctx, `INSERT INTO domains (customer_id, name, verify_token, created_at) VALUES (?, ?, ?, ?)`,
		c.ID, name, d.VerifyToken, now.Format(stamp))
	if isUnique(err) {
		return Domain{}, ErrTaken
	}
	if err != nil {
		return Domain{}, err
	}
	d.ID, _ = res.LastInsertId()
	return d, tx.Commit()
}

// heldElsewhere reports whether another account has proven the name, or a
// name it only looks like (lookAlike).
func heldElsewhere(ctx context.Context, tx *sql.Tx, name string, customerID int64) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM domains WHERE proven_at <> '' AND customer_id <> ?`, customerID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	looksLike := lookAlikeOf(name)
	for rows.Next() {
		var other string
		if err := rows.Scan(&other); err != nil {
			return false, err
		}
		if other == name || looksLike(other) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Prove marks a claim as proven once its ownership record is published, and
// drops every other customer's claim on the same name. It must run before
// the domain is added to the mail server. If someone else proved the name
// first it returns ErrTaken and changes nothing.
func (s *Store) Prove(ctx context.Context, d Domain, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A look-alike claimed before the name it looks like was proven stays
	// a claim, and so does a claim on the same name.
	if held, err := heldElsewhere(ctx, tx, d.Name, d.CustomerID); err != nil {
		return err
	} else if held {
		return ErrTaken
	}
	res, err := tx.ExecContext(ctx, `UPDATE domains SET proven_at = ?, lost_at = '', owner_missing = 0 WHERE id = ? AND proven_at = ''
		AND NOT EXISTS (SELECT 1 FROM domains WHERE name = ? AND proven_at <> '')`, at.UTC().Format(stamp), d.ID, d.Name)
	if isUnique(err) {
		return ErrTaken
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var mine string
		err := tx.QueryRowContext(ctx, `SELECT proven_at FROM domains WHERE id = ?`, d.ID).Scan(&mine)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaken // our claim lost and was dropped
		}
		if err != nil {
			return err
		}
		if mine == "" {
			return ErrTaken
		}
		return nil // already ours
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE name = ? AND id <> ? AND proven_at = ''
		AND id NOT IN (SELECT domain_id FROM mailboxes)`, d.Name, d.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// Proven reports whether any customer has proven the name.
func (s *Store) Proven(ctx context.Context, name string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM domains WHERE name = ? AND proven_at <> ''`, name).Scan(&n)
	return n > 0, err
}

const domainCols = `id, customer_id, name, verify_token, backend_id, created_at, proven_at, verified_at, dns_checked_at, dns_missing, owner_missing, lost_at, auth_failing, held_at`

func scanDomain(sc interface{ Scan(...any) error }) (Domain, error) {
	var d Domain
	var created, proven, verified, checked, missing, lost, held string
	if err := sc.Scan(&d.ID, &d.CustomerID, &d.Name, &d.VerifyToken, &d.BackendID, &created, &proven, &verified, &checked, &missing, &d.OwnerMissing, &lost, &d.AuthFailing, &held); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return d, ErrNotFound
		}
		return d, err
	}
	d.CreatedAt, _ = time.Parse(stamp, created)
	d.ProvenAt, _ = time.Parse(stamp, proven)
	d.VerifiedAt, _ = time.Parse(stamp, verified)
	d.DNSCheckedAt, _ = time.Parse(stamp, checked)
	d.LostAt, _ = time.Parse(stamp, lost)
	d.HeldAt, _ = time.Parse(stamp, held)
	if missing != "" {
		d.DNSMissing = strings.Split(missing, "\n")
	}
	return d, nil
}

// Domains lists a customer's domains.
func (s *Store) Domains(ctx context.Context, customerID int64) ([]Domain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+domainCols+` FROM domains WHERE customer_id = ? ORDER BY name`, customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Domain finds one of a customer's domains by name.
func (s *Store) Domain(ctx context.Context, customerID int64, name string) (Domain, error) {
	return scanDomain(s.db.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domains WHERE customer_id = ? AND name = ?`, customerID, name))
}

// SetBackendID records the mail server's id for a domain.
func (s *Store) SetBackendID(ctx context.Context, domainID int64, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE domains SET backend_id = ? WHERE id = ?`, id, domainID)
	return err
}

// SetVerified marks a domain's required DNS records as published.
func (s *Store) SetVerified(ctx context.Context, domainID int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE domains SET verified_at = ? WHERE id = ?`, at.UTC().Format(stamp), domainID)
	return err
}

// DueForRecheck lists up to limit ready domains whose records were last
// checked before the given time, or never, the longest waiting first.
func (s *Store) DueForRecheck(ctx context.Context, before time.Time, limit int) ([]Domain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+domainCols+` FROM domains
		WHERE verified_at <> '' AND (dns_checked_at = '' OR dns_checked_at < ?)
		ORDER BY dns_checked_at, id LIMIT ?`, before.UTC().Format(stamp), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SetDNSState records when a ready domain's records were checked and which
// required ones were missing or wrong.
func (s *Store) SetDNSState(ctx context.Context, domainID int64, at time.Time, missing []string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE domains SET dns_checked_at = ?, dns_missing = ? WHERE id = ?`,
		at.UTC().Format(stamp), strings.Join(missing, "\n"), domainID)
	return err
}

// SetOwnerMissing records how many daily checks in a row found a proven
// domain's ownership record gone.
func (s *Store) SetOwnerMissing(ctx context.Context, domainID int64, n int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE domains SET owner_missing = ? WHERE id = ?`, n, domainID)
	return err
}

// SetAuthState records how many daily checks in a row found a ready
// domain's SPF or DMARC record wrong, and when it was held (zero for not
// held).
func (s *Store) SetAuthState(ctx context.Context, domainID int64, failing int, heldAt time.Time) error {
	held := ""
	if !heldAt.IsZero() {
		held = heldAt.UTC().Format(stamp)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE domains SET auth_failing = ?, held_at = ? WHERE id = ?`, failing, held, domainID)
	return err
}

// BackendDomainIDs lists the mail server's id of every domain the panel
// has added to it, released ones included, because their mailboxes stay on
// the mail server.
func (s *Store) BackendDomainIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT backend_id FROM domains WHERE backend_id <> '' ORDER BY backend_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Release marks a proven domain as no longer proven, because its ownership
// record stayed gone. The name is then free for whoever can prove it. The
// domain's mailboxes, here and on the mail server, are kept.
func (s *Store) Release(ctx context.Context, domainID int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE domains SET proven_at = '', owner_missing = 0, lost_at = ? WHERE id = ? AND proven_at <> ''`,
		at.UTC().Format(stamp), domainID)
	return err
}

// OthersHaveMailboxes reports whether another account's record of the same
// name, such as one released earlier, still has mailboxes. Those mailboxes
// are on the mail server's domain of that name, so it can't be handed to a
// new owner until they are gone.
func (s *Store) OthersHaveMailboxes(ctx context.Context, d Domain) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mailboxes m JOIN domains d ON d.id = m.domain_id
		WHERE d.name = ? AND d.id <> ?`, d.Name, d.ID).Scan(&n)
	return n > 0, err
}

// DropReleased removes AliasZero's records of a released domain and its
// mailboxes, for the operator once the mailboxes are off the mail server.
// It never touches a domain that is proven or only claimed, and it deletes
// nothing on the mail server. It returns how many domain records it removed.
func (s *Store) DropReleased(ctx context.Context, name string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	const released = `SELECT id FROM domains WHERE name = ? AND proven_at = '' AND lost_at <> ''`
	if _, err := tx.ExecContext(ctx, `DELETE FROM mailboxes WHERE domain_id IN (`+released+`)`, name); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE id IN (`+released+`)`, name)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), tx.Commit()
}

// ReserveMailbox checks the customer's allowance and records the mailbox
// before the mail server makes it, so two requests can't both slip under
// the limit. Call DropMailbox if the server then refuses it.
func (s *Store) ReserveMailbox(ctx context.Context, c Customer, d Domain, local string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE d.customer_id = ?`, c.ID).Scan(&n); err != nil {
		return 0, err
	}
	if n >= c.MaxMailboxes {
		return 0, ErrLimit
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO mailboxes (domain_id, local, backend_id, created_at) VALUES (?, ?, '', ?)`,
		d.ID, local, time.Now().UTC().Format(stamp))
	if isUnique(err) {
		return 0, ErrTaken
	}
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, tx.Commit()
}

// FinishMailbox records the mail server's id for a reserved mailbox.
func (s *Store) FinishMailbox(ctx context.Context, id int64, backendID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE mailboxes SET backend_id = ? WHERE id = ?`, backendID, id)
	return err
}

// DropMailbox removes a reservation the mail server refused.
func (s *Store) DropMailbox(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM mailboxes WHERE id = ? AND backend_id = ''`, id)
	return err
}

// Mailboxes lists the finished mailboxes on a domain.
func (s *Store) Mailboxes(ctx context.Context, domainID int64) ([]Mailbox, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, domain_id, local, created_at FROM mailboxes WHERE domain_id = ? AND backend_id != '' ORDER BY local`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Mailbox
	for rows.Next() {
		var m Mailbox
		var created string
		if err := rows.Scan(&m.ID, &m.DomainID, &m.Local, &created); err != nil {
			return nil, err
		}
		m.CreatedAt, _ = time.Parse(stamp, created)
		out = append(out, m)
	}
	return out, rows.Err()
}
