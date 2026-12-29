package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// QuarantineKeep is how long a held mail is kept before Prune deletes it.
const QuarantineKeep = 30 * 24 * time.Hour

// The quarantine holds at most QuarantineMaxMails mails waiting for a
// decision, taking up at most QuarantineMaxBytes, so mail that is held
// rather than forwarded can't fill the disk. Released mail doesn't count.
// Each sender's domain has a share of that, see fits.
const (
	QuarantineMaxMails = 1000
	QuarantineMaxBytes = 1 << 30
)

// ErrQuarantineFull is returned by Quarantine when the quarantine, or the
// share of the sender's domain in it, is at its cap. The relay then asks the sending server to try again later, so the
// mail waits there and nothing is lost.
var ErrQuarantineFull = errors.New("quarantine full")

// Held is one customer mail the relay kept back instead of forwarding.
type Held struct {
	ID       string
	Alias    string // the support address it was sent to
	EnvFrom  string
	Sender   string // the From address, which the sender's domain did not vouch for
	Raw      []byte // empty in ListQuarantine
	Reason   string
	Released bool
	At       time.Time
	// Verified says the sender's domain passed DMARC with an aligned DKIM
	// signature. Only for the originals the mail shield keeps, see KeepFits.
	Verified bool
}

func (s *Store) quarantineAD(id, col string) string { return "quarantine:" + id + ":" + col }

// Quarantine keeps a mail back. mailID is its Message-ID, or another key
// that is the same on every delivery of the mail. It reports false, and
// keeps nothing, when the same mail is already held.
func (s *Store) Quarantine(ctx context.Context, mailID string, h Held) (string, bool, error) {
	key := s.msgKey(mailID)
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM quarantine WHERE mail_key = ?`, key).Scan(&n); err != nil {
		return "", false, err
	}
	if n > 0 {
		return "", false, nil
	}
	domain := s.shareKey(h.Sender)
	if h.Reason == "shield" && h.Verified {
		domain = verifiedKey(domain)
	}
	// Originals the mail shield keeps have a limit of their own, so a full
	// keep folder never holds up the mail that waits for a decision.
	if h.Reason != "shield" {
		ok, err := s.fits(ctx, `q.released = 0 AND q.reason != 'shield'`, domain, int64(len(h.Raw)), QuarantineMaxMails, QuarantineMaxBytes)
		if err != nil {
			return "", false, err
		}
		if !ok {
			return "", false, ErrQuarantineFull
		}
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", false, err
	}
	id := hex.EncodeToString(b)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO quarantine_domains (quarantine_id, domain_key) VALUES (?, ?)`, id, domain); err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO quarantine (id, mail_key, alias, env_from, sender, raw, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, key, strings.ToLower(h.Alias),
		s.seal.Seal(h.EnvFrom, s.quarantineAD(id, "env_from")),
		s.seal.Seal(h.Sender, s.quarantineAD(id, "sender")),
		s.seal.Seal(string(h.Raw), s.quarantineAD(id, "raw")),
		h.Reason, now()); err != nil {
		return "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return id, true, nil
}

// shareKey is a blind key for the domain a sender's address belongs to:
// the part someone registered, so subdomains count as one. Names under a
// suffix from the private part of the public suffix list, such as a dynamic
// DNS service that hands them out for free, count as the service's one
// domain.
func (s *Store) shareKey(sender string) string {
	d := strings.ToLower(strings.TrimSuffix(sender[strings.LastIndexByte(sender, '@')+1:], "."))
	if ps, icann := publicsuffix.PublicSuffix(d); !icann && strings.Contains(ps, ".") {
		d = ps
	} else if r, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		d = r
	}
	return s.Index("held-domain", d)
}

// verifiedKey marks the share key of a verified sender. Kept originals of
// verified and unverified senders of one domain are counted apart, so mail
// that only claims a domain can't use up what the domain's own mail keeps.
func verifiedKey(k string) string { return "v:" + k }

// fits reports whether one more mail fits, for everyone and for this sender's
// domain. A domain's share is as much as is still free (dynamic thresholds,
// Choudhury and Hahne, IEEE/ACM Trans. Networking 6(2), 1998). So one domain
// alone gets at most half, several share the rest, and there is always room
// left for a domain that has nothing here yet.
func (s *Store) fits(ctx context.Context, which, domain string, size, maxMails, maxBytes int64) (bool, error) {
	u, err := s.usage(ctx, which, domain)
	if err != nil {
		return false, err
	}
	return u.ownMails < maxMails-u.mails && u.ownBytes+size <= maxBytes-u.bytes, nil
}

// usage is what the mails that match take up: in all, of one domain, and
// of the senders that were not verified.
type usage struct{ mails, bytes, ownMails, ownBytes, unverifiedBytes int64 }

// usage counts the mails that match which, in all and of one domain.
func (s *Store) usage(ctx context.Context, which, domain string) (usage, error) {
	var u usage
	err := s.db.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(octet_length(q.raw)), 0),
		count(CASE WHEN d.domain_key = ?1 THEN 1 END), coalesce(sum(CASE WHEN d.domain_key = ?1 THEN octet_length(q.raw) END), 0),
		coalesce(sum(CASE WHEN d.domain_key IS NULL OR d.domain_key NOT LIKE 'v:%' THEN octet_length(q.raw) END), 0)
		FROM quarantine q LEFT JOIN quarantine_domains d ON d.quarantine_id = q.id WHERE `+which, domain).Scan(&u.mails, &u.bytes, &u.ownMails, &u.ownBytes, &u.unverifiedBytes)
	return u, err
}

// The keep folder's floor, the share of one domain and the part kept for
// verified senders, as parts of its limit. The floor is room that only a
// domain with nothing kept may use.
const (
	keepFloor    = 8 // an eighth
	keepShare    = 4 // a quarter
	keepVerified = 4 // a quarter
)

// KeepFits reports whether the original of a mail can be kept within limit
// bytes for all of them, and within the share of its sender's domain. One
// that is kept already always fits. verified says the sender's domain
// passed DMARC with an aligned DKIM signature (RFC 7489 section 3.1).
//
// The domains share the folder as fits shares the quarantine, with three
// more rules, so that domains taking turns can't fill it for everyone: no
// domain keeps more than a quarter, and an eighth is a floor kept for
// domains with nothing kept yet. A newcomer may take at most half of what
// is free in it, so a burst of new domains can't use it all at once either.
// And senders that were not verified, who can write any domain in From at
// no cost, keep at most three quarters together: the last quarter is for
// verified senders, whose domain is theirs.
func (s *Store) KeepFits(ctx context.Context, mailID, sender string, verified bool, size, limit int64) (bool, error) {
	if _, err := s.QuarantineID(ctx, mailID); err == nil {
		return true, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	key := s.shareKey(sender)
	if verified {
		key = verifiedKey(key)
	}
	u, err := s.usage(ctx, `q.reason = 'shield'`, key)
	if err != nil {
		return false, err
	}
	shared := limit - limit/keepFloor
	switch {
	case !verified && u.unverifiedBytes+size > limit-limit/keepVerified:
		return false, nil
	case u.ownBytes+size > limit/keepShare:
		return false, nil
	case u.ownBytes+size <= shared-u.bytes:
		return true, nil // within the domain's share of the shared part
	case u.ownMails == 0:
		return 2*size <= limit-u.bytes, nil // the floor, for a domain new here
	}
	return false, nil
}

// Quarantined loads a held mail, or ErrNotFound.
func (s *Store) Quarantined(ctx context.Context, id string) (Held, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	var h Held
	var env, sender, raw, at string
	err := s.db.QueryRowContext(ctx, `SELECT id, alias, env_from, sender, raw, reason, created_at FROM quarantine WHERE id = ?`, id).
		Scan(&h.ID, &h.Alias, &env, &sender, &raw, &h.Reason, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return h, ErrNotFound
	}
	if err != nil {
		return h, err
	}
	h.At = parseTime(at)
	if h.EnvFrom, err = s.seal.Open(env, s.quarantineAD(id, "env_from")); err != nil {
		return h, err
	}
	if h.Sender, err = s.seal.Open(sender, s.quarantineAD(id, "sender")); err != nil {
		return h, err
	}
	r, err := s.seal.Open(raw, s.quarantineAD(id, "raw"))
	h.Raw = []byte(r)
	return h, err
}

// ListQuarantine lists held mail, oldest first, without the mail itself.
func (s *Store) ListQuarantine(ctx context.Context) ([]Held, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, alias, sender, reason, released, created_at FROM quarantine ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Held
	for rows.Next() {
		var h Held
		var sender, at string
		if err := rows.Scan(&h.ID, &h.Alias, &sender, &h.Reason, &h.Released, &at); err != nil {
			return nil, err
		}
		if h.Sender, err = s.seal.Open(sender, s.quarantineAD(h.ID, "sender")); err != nil {
			return nil, err
		}
		h.At = parseTime(at)
		out = append(out, h)
	}
	return out, rows.Err()
}

// DropQuarantine deletes a held mail. It reports whether one was there.
func (s *Store) DropQuarantine(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM quarantine WHERE id = ?`, strings.ToLower(strings.TrimSpace(id)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseQuarantine marks a held mail for the service to forward. It
// reports whether one was there.
func (s *Store) ReleaseQuarantine(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE quarantine SET released = 1 WHERE id = ?`, strings.ToLower(strings.TrimSpace(id)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// HoldAgain takes back the release of a held mail that could not be
// forwarded, so it stays on the list and is not tried again by itself.
func (s *Store) HoldAgain(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE quarantine SET released = 0 WHERE id = ?`, id)
	return err
}

// ReleasedQuarantine lists the ids of held mail the owner released.
func (s *Store) ReleasedQuarantine(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM quarantine WHERE released = 1 ORDER BY created_at, id LIMIT 100`)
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

// Release is a note's offer to forward a held mail when its owner answers.
type Release struct {
	ID       string // the held mail
	Owner    string // the only mailbox that may answer
	Used     bool
	ReplyKey string // ConfirmKey of the mail that used it
}

func (s *Store) releaseID(token string) string { return s.seal.Index("release", lowerASCII(token)) }

// AddRelease stores a single-use token that releases the held mail id for
// owner. It works as long as the held mail is kept.
func (s *Store) AddRelease(ctx context.Context, token, id, owner string) error {
	key := s.releaseID(token)
	_, err := s.db.ExecContext(ctx, `INSERT INTO releases (id, quarantine_id, owner, created_at) VALUES (?, ?, ?, ?)`,
		key, id, s.seal.Seal(strings.ToLower(owner), "release:"+key+":owner"), now())
	return err
}

// Release loads a release by its token, or ErrNotFound.
func (s *Store) Release(ctx context.Context, token string) (Release, error) {
	key := s.releaseID(token)
	var r Release
	var owner, status string
	err := s.db.QueryRowContext(ctx, `SELECT quarantine_id, owner, status, reply_key FROM releases WHERE id = ?`, key).Scan(&r.ID, &owner, &status, &r.ReplyKey)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	r.Used = status != "open"
	r.Owner, err = s.seal.Open(owner, "release:"+key+":owner")
	return r, err
}

// UseRelease marks the held mail of an unused token for the service to
// forward, as ReleaseQuarantine does, and uses the token up, in one step.
// replyID is the id of the mail that asked. It reports false when the token
// was used already or the held mail is gone.
func (s *Store) UseRelease(ctx context.Context, token, replyID string) (bool, error) {
	key := s.releaseID(token)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE releases SET status = 'asked', reply_key = ? WHERE id = ? AND status = 'open'`, []any{s.msgKey(replyID), key}},
		{`UPDATE quarantine SET released = 1 WHERE id = (SELECT quarantine_id FROM releases WHERE id = ?)`, []any{key}},
	} {
		res, err := tx.ExecContext(ctx, q.sql, q.args...)
		if err != nil {
			return false, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return false, err
		}
	}
	return true, tx.Commit()
}

// ReleaseAsked is the owner mailbox that asked for a held mail with a token
// and has not heard back, or "" when nobody did.
func (s *Store) ReleaseAsked(ctx context.Context, id string) (string, error) {
	var key, owner string
	err := s.db.QueryRowContext(ctx, `SELECT id, owner FROM releases WHERE quarantine_id = ? AND status = 'asked' ORDER BY created_at DESC LIMIT 1`, id).Scan(&key, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return s.seal.Open(owner, "release:"+key+":owner")
}

// ReleaseAnswered records that the owner who asked for a held mail was told
// how it went.
func (s *Store) ReleaseAnswered(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE releases SET status = 'done' WHERE quarantine_id = ? AND status = 'asked'`, id)
	return err
}
