package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// SafeCopy is the index row of one safe copy (internal/safecopy). It holds
// no address and no subject: those are only inside the sealed file, which
// the server itself can't open.
type SafeCopy struct {
	ID     string
	Kind   string // forward, reply, start or queued
	Reason string // refused, waiting or given-up
	Size   int64  // bytes of the sealed file
	Here   bool   // the file is on this server, not only at the endpoint
	Tries  int    // failed sends seen for this mail
	// MaybeSent: a send of the mail may have arrived, since its answer was
	// lost. Once set it stays set, so a resend asks for --force.
	MaybeSent bool
	// Content is the hex SHA-256 of what the copy holds (safecopy.Hash).
	// Only its blind index is kept, so the server can check that a resend
	// file is this copy without being able to read it. It is set when the
	// row is added and never read back.
	Content  string
	Post     string // "", pending, posted or stopped
	PostTry  int
	PostNext time.Time
	Created  time.Time
	Updated  time.Time
}

// Post states of a safe copy.
const (
	SafePostPending = "pending"
	SafePostDone    = "posted"
	SafePostStopped = "stopped"
)

func (s *Store) safeKey(key string) string { return s.seal.Index("safe-copy", key) }

// NewSafeID returns a random id for a new safe copy.
func NewSafeID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

const safeCols = `id, kind, reason, size, here, tries, maybe_sent, post, post_tries, post_next, created_at, updated_at`

func scanSafe(sc interface{ Scan(...any) error }) (SafeCopy, error) {
	var c SafeCopy
	var next, created, updated string
	if err := sc.Scan(&c.ID, &c.Kind, &c.Reason, &c.Size, &c.Here, &c.Tries, &c.MaybeSent, &c.Post, &c.PostTry, &next, &created, &updated); err != nil {
		return c, err
	}
	if next != "" {
		c.PostNext = parseTime(next)
	}
	c.Created, c.Updated = parseTime(created), parseTime(updated)
	return c, nil
}

// SafeCopyFor returns the safe copy kept for the mail with this key, or
// ErrNotFound.
func (s *Store) SafeCopyFor(ctx context.Context, key string) (SafeCopy, error) {
	c, err := scanSafe(s.db.QueryRowContext(ctx, `SELECT `+safeCols+` FROM safe_copies WHERE mail_key = ?`, s.safeKey(key)))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// SafeCopyByID returns one safe copy, or ErrNotFound.
func (s *Store) SafeCopyByID(ctx context.Context, id string) (SafeCopy, error) {
	c, err := scanSafe(s.db.QueryRowContext(ctx, `SELECT `+safeCols+` FROM safe_copies WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// SafePostedSize is what a copy whose file was posted away still counts
// toward the size limit, so the rows stay bounded too.
const SafePostedSize = 8 << 10

// SafeRoom says whether a new copy fits, and if not, which limit stops it.
type SafeRoom int

const (
	SafeRoomOK       SafeRoom = iota
	SafeRoomFull              // all copies together are at maxBytes
	SafeRoomDomain            // the other side's domain used its share
	SafeRoomSender            // the other side's address used its share
	SafeRoomUnproven          // copies of mail that proved no domain used their part
)

// SafeShare is the side of a mail whose share of the folder a copy counts
// toward: the address on the other side, and the domain the relay proved
// for this mail (DMARC pass, an aligned DKIM signature or SPF pass that the
// receiving edge checked). Domain is "" when nothing proved one.
type SafeShare struct {
	Addr   string
	Domain string
}

// safeUnproven is the part of the folder, as a fraction of its limit, that
// copies of mail that proved no domain may take together: half.
const safeUnproven = 2

// safeShareKeys are the blind keys of a share. Mail that proved no domain
// can name any domain and any address at no cost, so all of it counts as
// one domain, and its addresses are counted apart from the same addresses
// in proven mail. Then forged mail can't use up what a customer's own mail
// keeps, and made-up domains get no fresh share each. The quarantine counts
// unverified senders apart in the same way (verifiedKey).
func (s *Store) safeShareKeys(sh SafeShare) (domain, sender string) {
	addr := strings.ToLower(strings.TrimSpace(sh.Addr))
	if sh.Domain == "" {
		return s.Index("safe-unproven", ""), s.seal.Index("safe-sender-unproven", addr)
	}
	return verifiedKey(s.shareKey(sh.Domain)), s.seal.Index("safe-sender", addr)
}

// SafeFits reports whether a new copy of size bytes fits under maxBytes for
// all copies together, within the share of the other side's domain and
// within the share of its address. A domain's share is as much as is still
// free, as in the quarantine (fits). One address may hold at most a tenth
// of maxBytes, so one sender can't fill the folder. An address with no
// copy yet may have one larger copy, up to half of what is still free, so
// one large mail is still kept in a small folder. Mail that proved no
// domain shares one domain's share and may take at most half of maxBytes,
// so the other half is always there for proven senders and owner replies.
func (s *Store) SafeFits(ctx context.Context, sh SafeShare, size, maxBytes int64) (SafeRoom, error) {
	domain, sender := s.safeShareKeys(sh)
	var bytes, own, addr int64
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(sum(w), 0), coalesce(sum(CASE WHEN domain_key = ?1 THEN w END), 0), coalesce(sum(CASE WHEN sender_key = ?2 THEN w END), 0)
		FROM (SELECT domain_key, sender_key, CASE WHEN here = 1 THEN size ELSE ?3 END AS w FROM safe_copies)`,
		domain, sender, SafePostedSize).Scan(&bytes, &own, &addr)
	switch {
	case err != nil:
		return SafeRoomFull, err
	case bytes+size > maxBytes:
		return SafeRoomFull, nil
	case sh.Domain == "" && own+size > maxBytes/safeUnproven:
		return SafeRoomUnproven, nil
	case own+size > maxBytes-bytes:
		if sh.Domain == "" {
			return SafeRoomUnproven, nil
		}
		return SafeRoomDomain, nil
	case addr+size > maxBytes/10 && (addr > 0 || size > (maxBytes-bytes)/2):
		return SafeRoomSender, nil
	}
	return SafeRoomOK, nil
}

// AddSafeCopy records a new safe copy for the mail with this key, counted
// toward the share sh. c.Created, when set, is the time inside the sealed
// file, so the row ages with the file. ErrDuplicate means a copy for the
// key is there already.
func (s *Store) AddSafeCopy(ctx context.Context, key string, sh SafeShare, c SafeCopy) error {
	t := now()
	created := t
	if !c.Created.IsZero() {
		created = c.Created.UTC().Format(stamp)
	}
	next := ""
	if !c.PostNext.IsZero() {
		next = c.PostNext.UTC().Format(stamp)
	}
	content := ""
	if c.Content != "" {
		content = s.seal.Index("safe-content", c.Content)
	}
	domain, sender := s.safeShareKeys(sh)
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO safe_copies (id, mail_key, domain_key, sender_key, kind, reason, size, tries, maybe_sent, content_key, post, post_tries, post_next, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?, ?)`, c.ID, s.safeKey(key), domain, sender, c.Kind, c.Reason, c.Size, c.MaybeSent, content, c.Post, next, created, t)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrDuplicate
	}
	return nil
}

// TouchSafeCopy counts one more failed send of the mail a copy keeps, with
// the reason it gives now. maybeSent, once true, stays true.
func (s *Store) TouchSafeCopy(ctx context.Context, id, reason string, maybeSent bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET reason = ?, maybe_sent = max(maybe_sent, ?), tries = tries + 1, updated_at = ? WHERE id = ?`, reason, maybeSent, now(), id)
	return err
}

// SafeContentIs reports whether content (hex SHA-256, see SafeCopy.Content)
// is what the copy with this id holds.
func (s *Store) SafeContentIs(ctx context.Context, id, content string) (bool, error) {
	var k string
	err := s.db.QueryRowContext(ctx, `SELECT content_key FROM safe_copies WHERE id = ?`, id).Scan(&k)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	return k != "" && hmac.Equal([]byte(k), []byte(s.seal.Index("safe-content", content))), nil
}

// RepostSafeCopies sets every copy whose post stopped back to pending, due
// now, with a fresh schedule. It returns how many.
func (s *Store) RepostSafeCopies(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET post = ?, post_tries = 0, post_next = ? WHERE post = ? AND here = 1`, SafePostPending, now(), SafePostStopped)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SafeCopyIDs reports which of ids have a row.
func (s *Store) SafeCopyIDs(ctx context.Context, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, id := range ids {
		var x string
		err := s.db.QueryRowContext(ctx, `SELECT id FROM safe_copies WHERE id = ?`, id).Scan(&x)
		if err == nil {
			out[id] = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return out, nil
}

// SafeCopies lists the safe copies, newest first.
func (s *Store) SafeCopies(ctx context.Context, limit int) ([]SafeCopy, error) {
	return s.safeList(ctx, `SELECT `+safeCols+` FROM safe_copies ORDER BY created_at DESC, id LIMIT ?`, limit)
}

// SafeCopiesBefore lists the safe copies made before t, for the cleanup.
func (s *Store) SafeCopiesBefore(ctx context.Context, t time.Time, limit int) ([]SafeCopy, error) {
	return s.safeList(ctx, `SELECT `+safeCols+` FROM safe_copies WHERE created_at < ? ORDER BY created_at LIMIT ?`, t.UTC().Format(stamp), limit)
}

// DueSafePosts lists the copies whose post to the owner's endpoint is due.
func (s *Store) DueSafePosts(ctx context.Context, t time.Time, limit int) ([]SafeCopy, error) {
	return s.safeList(ctx, `SELECT `+safeCols+` FROM safe_copies WHERE post = ? AND post_next <= ? ORDER BY post_next LIMIT ?`, SafePostPending, t.UTC().Format(stamp), limit)
}

func (s *Store) safeList(ctx context.Context, q string, args ...any) ([]SafeCopy, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SafeCopy
	for rows.Next() {
		c, err := scanSafe(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetSafePost records the state of a copy's post to the owner's endpoint.
func (s *Store) SetSafePost(ctx context.Context, id, state string, tries int, next time.Time) error {
	n := ""
	if !next.IsZero() {
		n = next.UTC().Format(stamp)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET post = ?, post_tries = ?, post_next = ? WHERE id = ?`, state, tries, n, id)
	return err
}

// DropSafeCopy removes the index row of a copy.
func (s *Store) DropSafeCopy(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM safe_copies WHERE id = ?`, id)
	return err
}

// SafeLocalGone records that a copy's file is no longer on this server,
// after it was posted with ALIASZERO_SAFE_COPY=post. It then counts only
// SafePostedSize toward the size limit.
func (s *Store) SafeLocalGone(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET here = 0 WHERE id = ?`, id)
	return err
}

// SafeTotals returns how many copies there are, the bytes their files take
// on this server and when the oldest was made.
func (s *Store) SafeTotals(ctx context.Context) (n int, bytes int64, oldest time.Time, err error) {
	var o sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(CASE WHEN here = 1 THEN size END), 0), min(created_at) FROM safe_copies`).Scan(&n, &bytes, &o)
	if o.Valid {
		oldest = parseTime(o.String)
	}
	return n, bytes, oldest, err
}

// SafeCountSince counts the copies made since t.
func (s *Store) SafeCountSince(ctx context.Context, t time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM safe_copies WHERE created_at >= ?`, t.UTC().Format(stamp)).Scan(&n)
	return n, err
}

// TakeSafeResend marks a copy as being put back in the delivery queue and
// reports whether this call marked it, so two runs at once can't both put
// it back. GiveBackSafeResend undoes the mark when that failed.
func (s *Store) TakeSafeResend(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET resent = 1 WHERE id = ? AND resent = 0`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// GiveBackSafeResend clears the mark TakeSafeResend set.
func (s *Store) GiveBackSafeResend(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE safe_copies SET resent = 0 WHERE id = ?`, id)
	return err
}
