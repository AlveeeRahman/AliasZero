// Package store keeps conversations in SQLite: which customer and support
// address each reply token stands for, and which message ids belong to it.
//
// Everything that names a person or could be used to answer as support is
// sealed (AES-256-GCM, see internal/seal): reply tokens, customer names and
// addresses, Message-IDs and customer OpenPGP keys. Lookups go through keyed
// blind indexes, so the file alone gives none of it away.
package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
	_ "modernc.org/sqlite"
)

// Status of a conversation.
const (
	StatusOpen    = "open"
	StatusRevoked = "revoked"
)

// Thread is one conversation between a customer and a support address.
type Thread struct {
	Token        string // the reply token, only known to the server
	ID           string // short public id shown by aliaszero threads
	Alias        string // the support address, as a full "Name <addr>" value
	CustomerName string
	CustomerAddr string
	Status       string
	Messages     int
	CreatedAt    time.Time
	UpdatedAt    time.Time
	RevokedAt    time.Time
	// Apart marks a conversation started for one unproven mail that claimed
	// a sender whose mail had proven itself in another conversation (see
	// MarkProvenSender). LatestThread never picks it.
	Apart bool
}

// ErrNotFound means no row matched.
var ErrNotFound = errors.New("not found")

// ErrDuplicate means a forward with this id was already sent.
var ErrDuplicate = errors.New("already sent")

// ErrAmbiguous means a short id matched more than one conversation.
var ErrAmbiguous = errors.New("more than one conversation matches, use more characters of the id")

// Store is the SQLite database.
type Store struct {
	db   *sql.DB
	seal *seal.Sealer
}

const schemaVersion = 2

const schema = `
CREATE TABLE IF NOT EXISTS threads (
	id TEXT PRIMARY KEY,           -- blind index of the token
	token TEXT NOT NULL,           -- sealed
	alias TEXT NOT NULL,           -- the public support address
	customer_name TEXT NOT NULL,   -- sealed
	customer_addr TEXT NOT NULL,   -- sealed
	customer_key TEXT NOT NULL,    -- blind index of the lower-case address
	status TEXT NOT NULL DEFAULT 'open',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	revoked_at TEXT NOT NULL DEFAULT '',
	apart INTEGER NOT NULL DEFAULT 0 -- 1: kept apart, see Thread.Apart
);
CREATE INDEX IF NOT EXISTS threads_customer ON threads(alias, customer_key, updated_at);
CREATE TABLE IF NOT EXISTS messages (
	message_key TEXT PRIMARY KEY,  -- blind index of the id the message arrived with
	outward_key TEXT NOT NULL,     -- blind index of the id the customer sees
	outward_id TEXT NOT NULL,      -- sealed
	thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	owner_sent INTEGER NOT NULL DEFAULT 0, -- 1 for mail the relay sent for an owner
	state TEXT NOT NULL DEFAULT 'sent',    -- 'pending' while a forward is being sent
	owner_id TEXT NOT NULL DEFAULT ''      -- sealed, the id an owner's own mail had
);
CREATE INDEX IF NOT EXISTS messages_outward ON messages(outward_key);
CREATE INDEX IF NOT EXISTS messages_thread ON messages(thread_id, created_at);
CREATE TABLE IF NOT EXISTS events (
	kind TEXT NOT NULL,
	subject TEXT NOT NULL,         -- a blind index, never an address
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_lookup ON events(kind, subject, created_at);
CREATE TABLE IF NOT EXISTS seen (
	key TEXT PRIMARY KEY,          -- a blind index
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS held_starts (
	id TEXT PRIMARY KEY,           -- blind index of the confirm token
	mail_key TEXT NOT NULL,        -- blind index of the held mail's Message-ID
	owner TEXT NOT NULL,           -- sealed: the owner address that wrote it
	customer TEXT NOT NULL,        -- sealed
	rcpt TEXT NOT NULL,            -- sealed: the start address it arrived at
	raw TEXT NOT NULL,             -- sealed: the whole held mail, '' once sent or expired
	status TEXT NOT NULL DEFAULT 'pending', -- pending, sending or sent
	confirm_key TEXT NOT NULL DEFAULT '',   -- blind index of the confirming mail's id
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS held_starts_mail ON held_starts(mail_key);
CREATE TABLE IF NOT EXISTS releases (
	id TEXT PRIMARY KEY,           -- blind index of the release token
	quarantine_id TEXT NOT NULL,
	owner TEXT NOT NULL,           -- sealed: the owner mailbox the note went to
	status TEXT NOT NULL DEFAULT 'open',  -- open, asked or done
	reply_key TEXT NOT NULL DEFAULT '',   -- blind index of the asking mail's id
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS releases_quarantine ON releases(quarantine_id);
CREATE TABLE IF NOT EXISTS pgp_keys (
	customer_key TEXT PRIMARY KEY,
	source TEXT NOT NULL,          -- wkd or autocrypt
	armored TEXT NOT NULL,         -- sealed
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS relay_key (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	secret TEXT NOT NULL,          -- sealed: the relay's own OpenPGP private key
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS suppressed (
	addr_key TEXT PRIMARY KEY,     -- blind index of the lower-case address
	addr TEXT NOT NULL,            -- sealed
	reason TEXT NOT NULL,          -- bounced, complained or suppressed
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bounce_failures (
	addr_key TEXT PRIMARY KEY,     -- blind index of the lower-case address
	first_at TEXT NOT NULL,        -- first failure report still counted
	last_at TEXT NOT NULL,         -- newest failure report
	n INTEGER NOT NULL             -- failure reports counted
);
CREATE TABLE IF NOT EXISTS quarantine (
	id TEXT PRIMARY KEY,           -- random id the owner names in the commands
	mail_key TEXT NOT NULL,        -- blind index of the mail's Message-ID, so a retry is held once
	alias TEXT NOT NULL,           -- the support address it was sent to
	env_from TEXT NOT NULL,        -- sealed: the envelope sender
	sender TEXT NOT NULL,          -- sealed: the From address, unverified
	raw TEXT NOT NULL,             -- sealed: the whole mail
	reason TEXT NOT NULL,          -- why it is held, for example dmarc
	released INTEGER NOT NULL DEFAULT 0, -- 1 once the owner released it, the service then forwards it
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS quarantine_mail ON quarantine(mail_key);
CREATE TABLE IF NOT EXISTS quarantine_domains (
	quarantine_id TEXT PRIMARY KEY,
	domain_key TEXT NOT NULL       -- blind index of the sender's domain, for its fair share
);
CREATE TABLE IF NOT EXISTS mail_shapes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_key TEXT NOT NULL,      -- blind index of the sender's domain
	shape TEXT NOT NULL,           -- counts such as links and files, no words
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_alarm (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	level REAL NOT NULL            -- how strange a mail must be to be labelled
);
CREATE TABLE IF NOT EXISTS room_jobs (
	quarantine_id TEXT PRIMARY KEY, -- the kept original with documents for the scan room
	tries INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS mail_shapes_domain ON mail_shapes(domain_key, id);
CREATE TABLE IF NOT EXISTS failures (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,            -- forward, reply, start or note
	rcpt TEXT NOT NULL,            -- sealed: who the mail was for
	reason TEXT NOT NULL,          -- sealed: the provider's answer, addresses masked
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS failures_time ON failures(created_at);
CREATE TABLE IF NOT EXISTS outqueue (
	id TEXT PRIMARY KEY,           -- random id
	env_from TEXT NOT NULL,        -- sealed: the envelope sender
	rcpt TEXT NOT NULL,            -- sealed: the recipient
	raw TEXT NOT NULL,             -- sealed: the whole mail, not yet signed
	created_at TEXT NOT NULL,
	next_at TEXT NOT NULL,         -- when to try again
	tries INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '', -- sealed: the last failure, addresses masked
	notified INTEGER NOT NULL DEFAULT 0  -- 1 once the owners were told it is late
);
CREATE INDEX IF NOT EXISTS outqueue_next ON outqueue(next_at);
CREATE TABLE IF NOT EXISTS sending (
	id TEXT PRIMARY KEY,           -- blind index of the mailbox and the mail's dedupe key
	token TEXT NOT NULL,           -- sealed: the reply token the forward used
	msg_id TEXT NOT NULL,          -- sealed: the Message-ID the forward used
	date TEXT NOT NULL,            -- the Date the forward used
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alias_state (
	alias TEXT PRIMARY KEY,        -- the support address, lower case
	state TEXT NOT NULL,           -- paused or disabled, an address with no row is on
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blocked (
	sender_key TEXT PRIMARY KEY,   -- blind index of the blocked address or @domain
	sender TEXT NOT NULL,          -- sealed: the blocked address or @domain
	hits INTEGER NOT NULL DEFAULT 0, -- mails dropped because of this entry
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS thread_cc (
	id TEXT PRIMARY KEY,           -- blind index of the conversation and the address
	thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
	addr TEXT NOT NULL,            -- sealed: a person on the customer's To or Cc
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS thread_cc_thread ON thread_cc(thread_id, created_at);
CREATE TABLE IF NOT EXISTS thread_proven (
	id TEXT PRIMARY KEY,           -- blind index of the conversation and a sender whose mail proved its From
	thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bounce_tokens (
	id TEXT PRIMARY KEY,           -- blind index of a conversation's bounce token
	thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS domains (
	domain_key TEXT PRIMARY KEY,   -- blind index of the domain
	name TEXT NOT NULL,            -- sealed: a domain added with aliaszero domains add
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS support_addresses (
	addr_key TEXT PRIMARY KEY,     -- blind index of the address
	addr TEXT NOT NULL,            -- sealed: a support address added with aliaszero addresses add
	name TEXT NOT NULL,            -- sealed: the name customers see, may be empty
	owners TEXT NOT NULL,          -- sealed: its own mailboxes, comma separated, empty for the shared ones
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS directory_rev (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	rev INTEGER NOT NULL           -- goes up on every change to domains or support_addresses
);
CREATE TABLE IF NOT EXISTS mtasts_cache (
	id TEXT PRIMARY KEY,           -- keyed index of the recipient domain
	policy TEXT NOT NULL,          -- sealed: the record id and the policy, as JSON
	expires TEXT NOT NULL          -- when max_age runs out (RFC 8461 section 3.2)
);
CREATE TABLE IF NOT EXISTS tlsrpt_counts (
	id TEXT PRIMARY KEY,           -- keyed index of the day and the session
	day TEXT NOT NULL,             -- UTC day, YYYY-MM-DD (RFC 8460 section 4.1)
	session TEXT NOT NULL,         -- sealed: recipient domain, policy, MX and result, as JSON
	n INTEGER NOT NULL             -- sessions counted
);
CREATE INDEX IF NOT EXISTS tlsrpt_counts_day ON tlsrpt_counts(day);
CREATE TABLE IF NOT EXISTS key_check (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	value TEXT NOT NULL            -- sealed: a fixed text, so a wrong key is caught at once
);
CREATE TABLE IF NOT EXISTS pipe_seen (
	key TEXT PRIMARY KEY,          -- blind index of the opened sealed mail's id
	state TEXT NOT NULL,           -- taken or done
	until TEXT NOT NULL,           -- after this the mail is too old to open anyway
	taken_at TEXT NOT NULL,
	domain_key TEXT NOT NULL DEFAULT '' -- blind index of the sender's domain, for its share
);
CREATE INDEX IF NOT EXISTS pipe_seen_until ON pipe_seen(until);
CREATE TABLE IF NOT EXISTS safe_copies (
	id TEXT PRIMARY KEY,           -- random id, also the name of the sealed file
	mail_key TEXT NOT NULL UNIQUE, -- blind index of the mail's key, so a retry finds its copy
	domain_key TEXT NOT NULL,      -- blind index of the other side's domain, for its share
	sender_key TEXT NOT NULL DEFAULT '', -- blind index of the other side's address, for its share
	kind TEXT NOT NULL,            -- forward, reply, start or queued
	reason TEXT NOT NULL,          -- refused, waiting or given-up
	size INTEGER NOT NULL,         -- bytes of the sealed file on this server
	tries INTEGER NOT NULL DEFAULT 1,
	maybe_sent INTEGER NOT NULL DEFAULT 0, -- a send of it may have arrived, set once and never cleared
	content_key TEXT NOT NULL DEFAULT '',  -- blind index of the sealed mail's content, to check a resend file
	resent INTEGER NOT NULL DEFAULT 0,     -- a queued copy was put back in the queue
	here INTEGER NOT NULL DEFAULT 1,       -- 0 once the file was posted away (ALIASZERO_SAFE_COPY=post)
	post TEXT NOT NULL DEFAULT '', -- '', pending, posted or stopped
	post_tries INTEGER NOT NULL DEFAULT 0,
	post_next TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS safe_copies_post ON safe_copies(post, post_next);
CREATE INDEX IF NOT EXISTS safe_copies_created ON safe_copies(created_at);
`

// Open opens or creates the database at path. Databases written by the first
// version, with plain text columns, are converted in place.
func Open(path string, s *seal.Sealer) (*Store, error) {
	if s == nil {
		return nil, errors.New("store: a data key is required")
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=secure_delete(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	st := &Store{db: db, seal: s}
	if err := st.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err := st.checkKey(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return st, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	var v int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v > schemaVersion {
		return fmt.Errorf("database was written by a newer AliasZero (schema %d), upgrade the binary", v)
	}
	if v == schemaVersion {
		if _, err := s.db.ExecContext(ctx, schema); err != nil {
			return err
		}
		return addMessageColumns(ctx, s.db)
	}
	var legacy int
	_ = s.db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('threads') WHERE name = 'customer_addr'`).Scan(&legacy)
	var hasID int
	_ = s.db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('threads') WHERE name = 'customer_key'`).Scan(&hasID)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if legacy > 0 && hasID == 0 {
		if err := s.convertV1(ctx, tx); err != nil {
			return fmt.Errorf("convert old database: %w", err)
		}
	} else if _, err := tx.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	if err := addMessageColumns(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

type queryExecer interface {
	execer
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// addMessageColumns adds the owner_sent and state columns to a messages
// table written before 2.2.0. Before then a row whose two ids differed was
// always mail sent for an owner, so those rows are marked as such.
func addMessageColumns(ctx context.Context, db queryExecer) error {
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('messages') WHERE name = 'owner_sent'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		for _, q := range []string{
			`ALTER TABLE messages ADD COLUMN owner_sent INTEGER NOT NULL DEFAULT 0`,
			`UPDATE messages SET owner_sent = 1 WHERE message_key <> outward_key`,
		} {
			if _, err := db.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("add owner_sent: %w", err)
			}
		}
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('messages') WHERE name = 'state'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := db.ExecContext(ctx, `ALTER TABLE messages ADD COLUMN state TEXT NOT NULL DEFAULT 'sent'`); err != nil {
			return fmt.Errorf("add state: %w", err)
		}
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('messages') WHERE name = 'owner_id'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := db.ExecContext(ctx, `ALTER TABLE messages ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add owner_id: %w", err)
		}
	}
	return addSafeColumns(ctx, db)
}

// addSafeColumns adds the columns of pipe_seen and safe_copies that the
// first test builds of 2.2.3 made their tables without. A released
// database has neither table before 2.2.3, so it gets them whole.
func addSafeColumns(ctx context.Context, db queryExecer) error {
	for _, c := range []struct{ table, col, def string }{
		{"pipe_seen", "domain_key", "TEXT NOT NULL DEFAULT ''"},
		{"safe_copies", "maybe_sent", "INTEGER NOT NULL DEFAULT 0"},
		{"safe_copies", "content_key", "TEXT NOT NULL DEFAULT ''"},
		{"safe_copies", "resent", "INTEGER NOT NULL DEFAULT 0"},
		{"safe_copies", "here", "INTEGER NOT NULL DEFAULT 1"},
		{"safe_copies", "sender_key", "TEXT NOT NULL DEFAULT ''"},
		{"threads", "apart", "INTEGER NOT NULL DEFAULT 0"},
	} {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('`+c.table+`') WHERE name = ?`, c.col).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.ExecContext(ctx, `ALTER TABLE `+c.table+` ADD COLUMN `+c.col+` `+c.def); err != nil {
				return fmt.Errorf("add %s.%s: %w", c.table, c.col, err)
			}
		}
	}
	// An earlier build marked a copy posted away by size 0. A sealed file
	// is never empty and nothing writes size 0 now, so this is checked on
	// every open, and a run cut short after the column was added is
	// finished later. The read comes first, so an open takes the write
	// lock only when there is something to fix.
	var old bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM safe_copies WHERE size = 0 AND here = 1)`).Scan(&old); err != nil {
		return fmt.Errorf("look for posted safe copies: %w", err)
	}
	if old {
		if _, err := db.ExecContext(ctx, `UPDATE safe_copies SET here = 0 WHERE size = 0 AND here = 1`); err != nil {
			return fmt.Errorf("mark posted safe copies: %w", err)
		}
	}
	return nil
}

// convertV1 seals the plain text columns of a first version database.
func (s *Store) convertV1(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`ALTER TABLE threads RENAME TO threads_v1`,
		`ALTER TABLE messages RENAME TO messages_v1`,
		`DROP INDEX IF EXISTS messages_outward`,
		`DROP INDEX IF EXISTS messages_token`,
		schema,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT token, alias, customer_name, customer_addr, created_at, updated_at FROM threads_v1`)
	if err != nil {
		return err
	}
	type row struct{ token, alias, name, addr, c, u string }
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.token, &r.alias, &r.name, &r.addr, &r.c, &r.u); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	rows.Close()
	for _, r := range all {
		if err := s.insertThread(ctx, tx, Thread{Token: r.token, Alias: r.alias, CustomerName: r.name, CustomerAddr: r.addr}, r.c, r.u); err != nil {
			return err
		}
	}
	mrows, err := tx.QueryContext(ctx, `SELECT message_id, outward_id, token, created_at FROM messages_v1`)
	if err != nil {
		return err
	}
	type mrow struct{ id, out, token, c string }
	var msgs []mrow
	for mrows.Next() {
		var m mrow
		if err := mrows.Scan(&m.id, &m.out, &m.token, &m.c); err != nil {
			mrows.Close()
			return err
		}
		msgs = append(msgs, m)
	}
	mrows.Close()
	for _, m := range msgs {
		if err := s.insertMessage(ctx, tx, m.token, m.id, m.out, m.c, m.id != m.out); err != nil {
			return err
		}
	}
	for _, q := range []string{`DROP TABLE messages_v1`, `DROP TABLE threads_v1`} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// stamp sorts as text, unlike RFC3339Nano, which trims trailing zeros.
const stamp = "2006-01-02T15:04:05.000000000Z"

func now() string { return time.Now().UTC().Format(stamp) }

func parseTime(v string) time.Time {
	t, _ := time.Parse(stamp, v)
	return t
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// lowerASCII lowers the ASCII letters A to Z of v and nothing else. Reply,
// bounce and confirm tokens are lower-case ASCII (base32), so a token
// written with U+212A KELVIN SIGN, which strings.ToLower folds to k, must
// not find the conversation of the ASCII one.
func lowerASCII(v string) string {
	b := []byte(v)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func (s *Store) threadID(token string) string { return s.seal.Index("token", lowerASCII(token)) }
func (s *Store) customerKey(addr string) string {
	return s.seal.Index("customer", strings.ToLower(strings.TrimSpace(addr)))
}
func (s *Store) msgKey(id string) string { return s.seal.Index("msgid", id) }

// CustomerKey is the blind index of an address, for rate limits and keys.
func (s *Store) CustomerKey(addr string) string { return s.customerKey(addr) }

// Index exposes the blind index for other per-value keys (replay checks).
func (s *Store) Index(kind, value string) string { return s.seal.Index(kind, value) }

func (s *Store) insertThread(ctx context.Context, x execer, t Thread, created, updated string) error {
	id := s.threadID(t.Token)
	_, err := x.ExecContext(ctx, `INSERT INTO threads (id, token, alias, customer_name, customer_addr, customer_key, status, created_at, updated_at, apart) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)`,
		id, s.seal.Seal(t.Token, "thread:"+id+":token"), t.Alias,
		s.seal.Seal(t.CustomerName, "thread:"+id+":customer_name"),
		s.seal.Seal(strings.ToLower(t.CustomerAddr), "thread:"+id+":customer_addr"),
		s.customerKey(t.CustomerAddr), created, updated, t.Apart)
	return err
}

func (s *Store) insertMessage(ctx context.Context, x execer, token, messageID, outwardID, created string, ownerSent bool) error {
	key := s.msgKey(messageID)
	ownerID := ""
	if ownerSent && isMessageID(messageID) {
		ownerID = s.seal.Seal(messageID, "message:"+key+":owner_id")
	}
	_, err := x.ExecContext(ctx, `INSERT OR IGNORE INTO messages (message_key, outward_key, outward_id, thread_id, created_at, owner_sent, owner_id) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		key, s.msgKey(outwardID), s.seal.Seal(outwardID, "message:"+key+":outward_id"), s.threadID(token), created, ownerSent, ownerID)
	return err
}

// isMessageID reports whether v is one <id> as mail carries it, and not a
// key the relay made up for mail that had no Message-ID.
func isMessageID(v string) bool {
	return len(v) > 2 && v[0] == '<' && v[len(v)-1] == '>' &&
		strings.Count(v, "<") == 1 && strings.Count(v, ">") == 1 && !strings.ContainsAny(v, " \t")
}

// OwnerID is the id an owner's own mail had, for the id the relay gave it
// when it went to the customer. A customer who answers names the second
// one, and the owner's mailbox only knows the first (RFC 5322 section
// 3.6.4). Only mail of the conversation token is looked at, so a customer
// who names an id of another conversation learns nothing of it. ErrNotFound
// when outwardID is not mail sent for an owner in that conversation or the
// owner's mail had no id.
func (s *Store) OwnerID(ctx context.Context, token, outwardID string) (string, error) {
	var key, sealed string
	err := s.db.QueryRowContext(ctx, `SELECT message_key, owner_id FROM messages WHERE outward_key = ? AND thread_id = ? AND owner_sent = 1 AND owner_id <> '' AND state = 'sent' LIMIT 1`, s.msgKey(outwardID), s.threadID(token)).
		Scan(&key, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return s.seal.Open(sealed, "message:"+key+":owner_id")
}

// CreateThread stores a new conversation.
func (s *Store) CreateThread(ctx context.Context, t Thread) error {
	n := now()
	return s.insertThread(ctx, s.db, t, n, n)
}

const threadCols = `t.id, t.token, t.alias, t.customer_name, t.customer_addr, t.status, t.created_at, t.updated_at, t.revoked_at, (SELECT count(*) FROM messages m WHERE m.thread_id = t.id)`

func (s *Store) scanThread(sc interface{ Scan(...any) error }) (Thread, error) {
	var t Thread
	var tok, name, addr, c, u, r string
	if err := sc.Scan(&t.ID, &tok, &t.Alias, &name, &addr, &t.Status, &c, &u, &r, &t.Messages); err != nil {
		return t, err
	}
	var err error
	if t.Token, err = s.seal.Open(tok, "thread:"+t.ID+":token"); err != nil {
		return t, fmt.Errorf("thread %s: %w", t.ID[:12], err)
	}
	if t.CustomerName, err = s.seal.Open(name, "thread:"+t.ID+":customer_name"); err != nil {
		return t, fmt.Errorf("thread %s: %w", t.ID[:12], err)
	}
	if t.CustomerAddr, err = s.seal.Open(addr, "thread:"+t.ID+":customer_addr"); err != nil {
		return t, fmt.Errorf("thread %s: %w", t.ID[:12], err)
	}
	t.CreatedAt, t.UpdatedAt, t.RevokedAt = parseTime(c), parseTime(u), parseTime(r)
	t.ID = t.ID[:16]
	return t, nil
}

// Thread loads a conversation by its reply token.
func (s *Store) Thread(ctx context.Context, token string) (Thread, error) {
	t, err := s.scanThread(s.db.QueryRowContext(ctx, `SELECT `+threadCols+` FROM threads t WHERE t.id = ?`, s.threadID(token)))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

// Touch marks a conversation as active, which keeps it from being pruned.
func (s *Store) Touch(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE threads SET updated_at = ? WHERE id = ?`, now(), s.threadID(token))
	return err
}

// AddMessage records a message of a conversation. messageID is the id the
// message arrived with, outwardID the id the customer sees.
func (s *Store) AddMessage(ctx context.Context, token, messageID, outwardID string) error {
	return s.insertMessage(ctx, s.db, token, messageID, outwardID, now(), false)
}

// AddOwnerSent records a mail the relay sent for an owner, a reply or a
// start. messageID is the id the owner's mail arrived with, outwardID the
// new id the customer sees. OwnerSentThread finds only these rows.
func (s *Store) AddOwnerSent(ctx context.Context, token, messageID, outwardID string) error {
	return s.insertMessage(ctx, s.db, token, messageID, outwardID, now(), true)
}

// ForwardID is one id a forward to an owner is known by: Key is the id to
// look it up by, Outward the id the customer sees.
type ForwardID struct{ Key, Outward string }

// ReserveForward records a forward before it is sent: the conversation, when
// newThread is set, and each id of the forward as pending, in one
// transaction. A pending row is not seen by Lookup, so a delivery retried
// after a failed send is forwarded again, and the conversation already
// exists when the owner answers. A pending row left by an earlier try that
// died during the send moves to this try's conversation. ErrDuplicate means
// the first id was already sent.
func (s *Store) ReserveForward(ctx context.Context, newThread *Thread, token string, ids []ForwardID) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	n := now()
	if newThread != nil {
		if err := s.insertThread(ctx, tx, *newThread, n, n); err != nil {
			return fmt.Errorf("create thread: %w", err)
		}
	}
	for i, id := range ids {
		key := s.msgKey(id.Key)
		res, err := tx.ExecContext(ctx, `INSERT INTO messages (message_key, outward_key, outward_id, thread_id, created_at, state) VALUES (?, ?, ?, ?, ?, 'pending')
			ON CONFLICT(message_key) DO UPDATE SET outward_key = excluded.outward_key, outward_id = excluded.outward_id, thread_id = excluded.thread_id, created_at = excluded.created_at
			WHERE messages.state = 'pending'`,
			key, s.msgKey(id.Outward), s.seal.Seal(id.Outward, "message:"+key+":outward_id"), s.threadID(token), n)
		if err != nil {
			return err
		}
		if c, _ := res.RowsAffected(); c == 0 && i == 0 {
			return ErrDuplicate
		}
	}
	return tx.Commit()
}

// ForwardSent marks the ids of a forward as sent.
func (s *Store) ForwardSent(ctx context.Context, ids []ForwardID) error {
	for _, id := range ids {
		if _, err := s.db.ExecContext(ctx, `UPDATE messages SET state = 'sent' WHERE message_key = ?`, s.msgKey(id.Key)); err != nil {
			return err
		}
	}
	return nil
}

// ReleaseForward removes the pending ids of a forward whose send failed, and
// the conversation too when dropThread is set and nothing else is in it.
func (s *Store) ReleaseForward(ctx context.Context, token string, ids []ForwardID, dropThread bool) error {
	for _, id := range ids {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM messages WHERE message_key = ? AND state = 'pending'`, s.msgKey(id.Key)); err != nil {
			return err
		}
	}
	if !dropThread {
		return nil
	}
	tid := s.threadID(token)
	_, err := s.db.ExecContext(ctx, `DELETE FROM threads WHERE id = ? AND NOT EXISTS (SELECT 1 FROM messages WHERE thread_id = ?)`, tid, tid)
	return err
}

// Lookup finds the conversation and outward id of a message id, matching
// either the id it arrived with or the id the customer saw.
func (s *Store) Lookup(ctx context.Context, id string) (token, outwardID string, err error) {
	k := s.msgKey(id)
	var key, sealedOut, sealedTok, tid string
	err = s.db.QueryRowContext(ctx, `SELECT m.message_key, m.outward_id, t.token, t.id FROM messages m JOIN threads t ON t.id = m.thread_id WHERE (m.message_key = ? OR m.outward_key = ?) AND m.state = 'sent' LIMIT 1`, k, k).
		Scan(&key, &sealedOut, &sealedTok, &tid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if outwardID, err = s.seal.Open(sealedOut, "message:"+key+":outward_id"); err != nil {
		return "", "", err
	}
	token, err = s.seal.Open(sealedTok, "thread:"+tid+":token")
	return token, outwardID, err
}

// LatestThread is the most recently active open conversation between a
// support address and a customer. One kept apart is never picked.
func (s *Store) LatestThread(ctx context.Context, alias, customerAddr string) (string, error) {
	var id, tok string
	err := s.db.QueryRowContext(ctx, `SELECT id, token FROM threads WHERE alias = ? AND customer_key = ? AND status = 'open' AND apart = 0 ORDER BY updated_at DESC, rowid DESC LIMIT 1`,
		alias, s.customerKey(customerAddr)).Scan(&id, &tok)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return s.seal.Open(tok, "thread:"+id+":token")
}

// LastOutwardID is the newest id of a conversation as the customer sees it.
func (s *Store) LastOutwardID(ctx context.Context, token string) (string, error) {
	var key, out string
	err := s.db.QueryRowContext(ctx, `SELECT message_key, outward_id FROM messages WHERE thread_id = ? AND state = 'sent' ORDER BY rowid DESC LIMIT 1`, s.threadID(token)).Scan(&key, &out)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return s.seal.Open(out, "message:"+key+":outward_id")
}

// List returns conversations, most recently active first.
func (s *Store) List(ctx context.Context, limit int) ([]Thread, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+threadCols+` FROM threads t ORDER BY t.updated_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Thread
	for rows.Next() {
		t, err := s.scanThread(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SetStatus revokes or reopens the conversation whose public id starts with
// idPrefix (at least 6 characters).
func (s *Store) SetStatus(ctx context.Context, idPrefix, status string) (Thread, error) {
	idPrefix = strings.ToLower(strings.TrimSpace(idPrefix))
	if len(idPrefix) < 6 || strings.Trim(idPrefix, "0123456789abcdef") != "" {
		return Thread{}, errors.New("give at least 6 characters of the conversation id, as shown by aliaszero threads")
	}
	if status != StatusOpen && status != StatusRevoked {
		return Thread{}, fmt.Errorf("unknown status %q", status)
	}
	var ids []string
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM threads WHERE substr(id, 1, ?) = ?`, len(idPrefix), idPrefix)
	if err != nil {
		return Thread{}, err
	}
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	switch len(ids) {
	case 0:
		return Thread{}, ErrNotFound
	case 1:
	default:
		return Thread{}, ErrAmbiguous
	}
	rev := ""
	if status == StatusRevoked {
		rev = now()
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE threads SET status = ?, revoked_at = ? WHERE id = ?`, status, rev, ids[0]); err != nil {
		return Thread{}, err
	}
	t, err := s.scanThread(s.db.QueryRowContext(ctx, `SELECT `+threadCols+` FROM threads t WHERE t.id = ?`, ids[0]))
	return t, err
}

// RevokeCustomer closes every open conversation with one customer address
// and returns how many.
func (s *Store) RevokeCustomer(ctx context.Context, addr string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE threads SET status = 'revoked', revoked_at = ? WHERE customer_key = ? AND status = 'open'`, now(), s.customerKey(addr))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AddEvent records that something happened, for rate limits.
func (s *Store) AddEvent(ctx context.Context, kind, subject string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO events (kind, subject, created_at) VALUES (?, ?, ?)`, kind, subject, now())
	return err
}

// CountEvents counts events of a kind for a subject since a time. An empty
// subject counts every subject.
func (s *Store) CountEvents(ctx context.Context, kind, subject string, since time.Time) (int, error) {
	var n int
	q := `SELECT count(*) FROM events WHERE kind = ? AND created_at >= ?`
	args := []any{kind, since.UTC().Format(stamp)}
	if subject != "" {
		q += ` AND subject = ?`
		args = append(args, subject)
	}
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// FirstTime records key and reports whether it was new. It is how replays
// and duplicate deliveries are caught.
func (s *Store) FirstTime(ctx context.Context, key string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO seen (key, created_at) VALUES (?, ?)`, key, now())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Forget removes a record made by FirstTime, so a send that failed for a
// passing reason can be tried again.
func (s *Store) Forget(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM seen WHERE key = ?`, key)
	return err
}

// MarkAt records key with the time t, replacing an earlier mark of the
// same key. Marks live in the same table as FirstTime records and are
// pruned with them after 30 days.
func (s *Store) MarkAt(ctx context.Context, key string, t time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO seen (key, created_at) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET created_at = excluded.created_at`, key, t.UTC().Format(stamp))
	return err
}

// MarkedAt returns the time MarkAt recorded for key, or ErrNotFound.
func (s *Store) MarkedAt(ctx context.Context, key string) (time.Time, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT created_at FROM seen WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrNotFound
	}
	if err != nil {
		return time.Time{}, err
	}
	return parseTime(v), nil
}

// Held start statuses.
const (
	HeldPending = "pending" // waiting for the owner's confirmation
	HeldSending = "sending" // confirmed, being sent now
	HeldSent    = "sent"
)

// HeldStart is an owner's mail to a start address that waits for the owner
// to confirm it, because its DKIM signature does not cover To.
type HeldStart struct {
	Token      string // the confirm token, only known to the owner's mailbox
	MailID     string // the held mail's Message-ID
	Owner      string // the owner address that wrote it
	Customer   string
	Rcpt       string // the start address it arrived at
	Raw        []byte
	Status     string
	ConfirmKey string // blind index of the confirming mail's id, once confirmed
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

func (s *Store) heldID(token string) string { return s.seal.Index("confirm", lowerASCII(token)) }

// Hold stores a held start.
func (s *Store) Hold(ctx context.Context, h HeldStart) error {
	id := s.heldID(h.Token)
	_, err := s.db.ExecContext(ctx, `INSERT INTO held_starts (id, mail_key, owner, customer, rcpt, raw, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
		id, s.msgKey(h.MailID),
		s.seal.Seal(strings.ToLower(h.Owner), "held:"+id+":owner"),
		s.seal.Seal(strings.ToLower(h.Customer), "held:"+id+":customer"),
		s.seal.Seal(strings.ToLower(h.Rcpt), "held:"+id+":rcpt"),
		s.seal.Seal(string(h.Raw), "held:"+id+":raw"),
		h.CreatedAt.UTC().Format(stamp), h.ExpiresAt.UTC().Format(stamp))
	return err
}

const heldCols = `id, owner, customer, rcpt, raw, status, confirm_key, created_at, expires_at`

func (s *Store) scanHeld(sc interface{ Scan(...any) error }) (HeldStart, error) {
	var h HeldStart
	var id, owner, cust, rcpt, raw, c, e string
	if err := sc.Scan(&id, &owner, &cust, &rcpt, &raw, &h.Status, &h.ConfirmKey, &c, &e); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return h, ErrNotFound
		}
		return h, err
	}
	var err error
	open := func(v, col string) string {
		if err != nil {
			return ""
		}
		var out string
		out, err = s.seal.Open(v, "held:"+id+":"+col)
		return out
	}
	h.Owner, h.Customer, h.Rcpt = open(owner, "owner"), open(cust, "customer"), open(rcpt, "rcpt")
	if raw != "" { // cleared once sent or expired
		h.Raw = []byte(open(raw, "raw"))
	}
	h.CreatedAt, h.ExpiresAt = parseTime(c), parseTime(e)
	return h, err
}

// Held loads a held start by its confirm token.
func (s *Store) Held(ctx context.Context, token string) (HeldStart, error) {
	h, err := s.scanHeld(s.db.QueryRowContext(ctx, `SELECT `+heldCols+` FROM held_starts WHERE id = ?`, s.heldID(token)))
	h.Token = token
	return h, err
}

// HeldForMail loads the held start made for a mail, by its Message-ID.
func (s *Store) HeldForMail(ctx context.Context, mailID string) (HeldStart, error) {
	return s.scanHeld(s.db.QueryRowContext(ctx, `SELECT `+heldCols+` FROM held_starts WHERE mail_key = ? ORDER BY created_at LIMIT 1`, s.msgKey(mailID)))
}

// ClaimHeld moves a pending held start that has not expired by now to
// sending, for the confirming mail confirmID. It reports false when another
// confirmation got there first or the hold expired, so only one send can
// ever start.
func (s *Store) ClaimHeld(ctx context.Context, token, confirmID string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE held_starts SET status = 'sending', confirm_key = ? WHERE id = ? AND status = 'pending' AND expires_at > ?`,
		s.msgKey(confirmID), s.heldID(token), now.UTC().Format(stamp))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ConfirmKey is the blind index ClaimHeld records for a confirming mail.
func (s *Store) ConfirmKey(confirmID string) string { return s.msgKey(confirmID) }

// SetHeldStatus sets the status of a held start. Back to pending also clears
// the confirming mail, so a later confirmation can claim it. Sent also
// deletes the held mail itself, which is no longer needed.
func (s *Store) SetHeldStatus(ctx context.Context, token, status string) error {
	q := `UPDATE held_starts SET status = ? WHERE id = ?`
	switch status {
	case HeldPending:
		q = `UPDATE held_starts SET status = ?, confirm_key = '' WHERE id = ?`
	case HeldSent:
		q = `UPDATE held_starts SET status = ?, raw = '' WHERE id = ?`
	}
	_, err := s.db.ExecContext(ctx, q, status, s.heldID(token))
	return err
}

// DropHeld deletes a held start.
func (s *Store) DropHeld(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM held_starts WHERE id = ?`, s.heldID(token))
	return err
}

// PutKey stores a customer's OpenPGP public key.
func (s *Store) PutKey(ctx context.Context, addr, source, armored string) error {
	k := s.customerKey(addr)
	_, err := s.db.ExecContext(ctx, `INSERT INTO pgp_keys (customer_key, source, armored, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(customer_key) DO UPDATE SET source = excluded.source, armored = excluded.armored, updated_at = excluded.updated_at`,
		k, source, s.seal.Seal(armored, "key:"+k), now())
	return err
}

// Key loads a customer's OpenPGP public key.
func (s *Store) Key(ctx context.Context, addr string) (source, armored string, updated time.Time, err error) {
	k := s.customerKey(addr)
	var sealed, u string
	err = s.db.QueryRowContext(ctx, `SELECT source, armored, updated_at FROM pgp_keys WHERE customer_key = ?`, k).Scan(&source, &sealed, &u)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", time.Time{}, ErrNotFound
	}
	if err != nil {
		return "", "", time.Time{}, err
	}
	armored, err = s.seal.Open(sealed, "key:"+k)
	return source, armored, parseTime(u), err
}

// RelayKey loads the relay's own OpenPGP private key. found is false when
// none has been made yet.
func (s *Store) RelayKey(ctx context.Context) (data []byte, found bool, err error) {
	var sealed string
	err = s.db.QueryRowContext(ctx, `SELECT secret FROM relay_key WHERE id = 1`).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	plain, err := s.seal.Open(sealed, "relay-key")
	if err != nil {
		return nil, false, err
	}
	data, err = base64.StdEncoding.DecodeString(plain)
	return data, err == nil, err
}

// PutRelayKey replaces the relay's OpenPGP private key. The old row is
// overwritten with zeros (secure_delete), and the write-ahead log is folded
// into the database and emptied, so a key part the caller removed is not
// left in either file. Copies outside the database, such as backups and
// what the disk itself keeps, are out of reach.
func (s *Store) PutRelayKey(ctx context.Context, data []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO relay_key (id, secret, updated_at) VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET secret = excluded.secret, updated_at = excluded.updated_at`,
		s.seal.Seal(base64.StdEncoding.EncodeToString(data), "relay-key"), now())
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// Prune deletes conversations idle for longer than keep, rate limit events
// older than two days, held mails whose hold ended, replay records and
// held starts older than thirty days, and opened sealed mail that is too old
// to open again, and returns
// how many conversations went.
func (s *Store) Prune(ctx context.Context, keep time.Duration) (int64, error) {
	cut := time.Now().UTC().Add(-keep).Format(stamp)
	res, err := s.db.ExecContext(ctx, `DELETE FROM threads WHERE updated_at < ?`, cut)
	if err != nil {
		return 0, err
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM events WHERE created_at < ?`, time.Now().UTC().Add(-48*time.Hour).Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM seen WHERE created_at < ?`, time.Now().UTC().Add(-30*24*time.Hour).Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM pgp_keys WHERE updated_at < ?`, cut)
	// A held mail that was never confirmed is deleted once its hold ends.
	// The row without the mail is kept for 30 days, like replay records, so
	// a late retry of the same mail gets the same answer.
	_, _ = s.db.ExecContext(ctx, `UPDATE held_starts SET raw = '' WHERE raw != '' AND expires_at < ?`, time.Now().UTC().Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM held_starts WHERE created_at < ?`, time.Now().UTC().Add(-30*24*time.Hour).Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM quarantine WHERE created_at < ?`, time.Now().UTC().Add(-QuarantineKeep).Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM quarantine_domains WHERE quarantine_id NOT IN (SELECT id FROM quarantine)`)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM releases WHERE created_at < ?`, time.Now().UTC().Add(-QuarantineKeep).Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM failures WHERE created_at < ?`, time.Now().UTC().Add(-FailureKeep).Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM sending WHERE created_at < ?`, time.Now().UTC().Add(-SendingKeep).Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM bounce_failures WHERE last_at < ?`, time.Now().UTC().Add(-BounceFailureKeep).Format(stamp))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM pipe_seen WHERE until < ?`, time.Now().UTC().Format(stamp))
	return res.RowsAffected()
}

// RelayMadeThread finds the conversation of a mail the relay sent by an id
// the relay made for it: a forward's own id (the key of a forward row) or
// the id a reply or start went out with (the outward id of an owner row).
// The customer's own id, which a forward row also holds as its outward id,
// and the id an owner's own mail had never match.
func (s *Store) RelayMadeThread(ctx context.Context, id string) (string, error) {
	k := s.msgKey(id)
	var sealedTok, tid string
	err := s.db.QueryRowContext(ctx, `SELECT t.token, t.id FROM messages m JOIN threads t ON t.id = m.thread_id
		WHERE m.state = 'sent' AND ((m.owner_sent = 0 AND m.message_key = ?) OR (m.owner_sent = 1 AND m.outward_key = ?)) LIMIT 1`, k, k).
		Scan(&sealedTok, &tid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return s.seal.Open(sealedTok, "thread:"+tid+":token")
}

// OwnerSentThread finds the conversation of a mail the relay sent for an
// owner (a reply or a start) by the id the customer saw. Only rows recorded
// with AddOwnerSent match, never a forward to the owner.
func (s *Store) OwnerSentThread(ctx context.Context, outwardID string) (string, error) {
	k := s.msgKey(outwardID)
	var sealedTok, tid string
	err := s.db.QueryRowContext(ctx, `SELECT t.token, t.id FROM messages m JOIN threads t ON t.id = m.thread_id WHERE m.outward_key = ? AND m.owner_sent = 1 LIMIT 1`, k).
		Scan(&sealedTok, &tid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return s.seal.Open(sealedTok, "thread:"+tid+":token")
}
