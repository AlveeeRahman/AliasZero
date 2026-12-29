// Package safecopy keeps a sealed copy of mail AliasZero had in hand and
// could not deliver, so the owner can open it and send it again later. It
// is off unless ALIASZERO_SAFE_COPY is set.
//
// A copy is sealed with internal/pqc to the owner's offline recovery key,
// the same key backups use, and signed with the server's ML-DSA key. The
// server can't open its own copies: only the offline key does. So a stolen
// server, or the owner's own WordPress site or VPS that holds posted copies,
// can't read them.
//
// Copies are written the maildir way (cr.yp.to/proto/maildir.html): into
// tmp/ under a unique name, fsynced, renamed into new/, and the folder is
// fsynced too, since fsync(2) says the rename is only on disk after that.
// The database holds one index row per copy, without any address.
//
// One copy is kept per mail, and a copy is never written again: a retry of
// the same mail only counts it in its row, and once a retry gets through,
// the copy is removed.
package safecopy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
	"github.com/AlveeeRahman/AliasZero/internal/pqc"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// What a copy keeps.
const (
	KindForward = "forward" // a customer's mail to the owner
	KindReply   = "reply"   // the owner's reply to a customer
	KindStart   = "start"   // the owner's first mail to a customer
	KindQueued  = "queued"  // a built mail the delivery queue gave up on
)

// Stage says where a copy came from, and so how it is sent again.
const (
	// StageReceived: the mail as the relay got it. aliaszero safe resend
	// hands it to the running server's inbound route, so it goes through
	// every check again, and the relay's duplicate check drops it when the
	// sending server's own retry already delivered it.
	StageReceived = "received"
	// StageBuilt: the mail as built for sending. A resend puts it back in
	// the delivery queue.
	StageBuilt = "built"
)

// Why a copy was kept.
const (
	ReasonRefused = "refused"  // refused for good, the sender got a bounce
	ReasonWaiting = "waiting"  // a temporary failure, the sending server still has it
	ReasonGivenUp = "given-up" // the delivery queue gave up after its give-up time
)

// Defaults for the settings.
const (
	DefaultKeep     = 30 * 24 * time.Hour
	DefaultMaxBytes = 1 << 30
	// MinFree is the disk space a copy must leave free, so the folder never
	// takes the space the database needs.
	MinFree = 256 << 20
)

// ErrFull means a copy was not kept: the folder or the sender's share of it
// is at its size limit, or the disk is nearly full. Nothing is deleted to
// make room.
var ErrFull = errors.New("safe copy folder full")

// Copy is one mail to keep.
type Copy struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Stage   string `json:"stage"`
	Reason  string `json:"reason"`
	Detail  string `json:"detail,omitempty"` // the provider's answer, addresses masked
	EnvFrom string `json:"env_from"`
	Rcpt    string `json:"rcpt"`
	// MaybeSent: the last send may have arrived, since its answer to the
	// final dot was lost (RFC 5321 section 4.5.3.2.6). A resend then needs
	// --force.
	MaybeSent bool      `json:"maybe_sent,omitempty"`
	Created   time.Time `json:"created"`
	Raw       []byte    `json:"raw"`
	// Proven is, for a forward, the sender as far as the relay proved it:
	// the From address and its domain when DMARC passed or a DKIM signature
	// aligned with it passed, else the envelope sender and its domain when
	// SPF passed. Its Domain is "" when nothing proved one. It decides whose
	// share of the folder the copy counts toward, and is not kept in the
	// sealed file.
	Proven store.SafeShare `json:"-"`
}

// Index is where the index rows live. *store.Store is one.
type Index interface {
	SafeCopyFor(ctx context.Context, key string) (store.SafeCopy, error)
	SafeCopyByID(ctx context.Context, id string) (store.SafeCopy, error)
	SafeFits(ctx context.Context, sh store.SafeShare, size, maxBytes int64) (store.SafeRoom, error)
	AddSafeCopy(ctx context.Context, key string, sh store.SafeShare, c store.SafeCopy) error
	TouchSafeCopy(ctx context.Context, id, reason string, maybeSent bool) error
	SafeCopyIDs(ctx context.Context, ids []string) (map[string]bool, error)
	SafeCountSince(ctx context.Context, t time.Time) (int, error)
	SafeCopiesBefore(ctx context.Context, t time.Time, limit int) ([]store.SafeCopy, error)
	DueSafePosts(ctx context.Context, t time.Time, limit int) ([]store.SafeCopy, error)
	SetSafePost(ctx context.Context, id, state string, tries int, next time.Time) error
	SafeLocalGone(ctx context.Context, id string) error
	DropSafeCopy(ctx context.Context, id string) error
}

// Keeper writes, posts and cleans up safe copies.
type Keeper struct {
	Dir    string
	To     *pqc.RecipientPublic // the offline recovery key's public half
	Signer *pqc.SigningKey      // the server's key, from the key ring
	Index  Index
	// MaxBytes caps what the copies take on this server. Zero means
	// DefaultMaxBytes.
	MaxBytes int64
	// Keep is how long a copy is kept. Zero means DefaultKeep.
	Keep time.Duration
	// Post, when set, also posts each copy to the owner's own endpoint.
	// PostOnly removes the local file once the endpoint took it.
	Post     *Poster
	PostOnly bool
	Log      *slog.Logger
	Now      func() time.Time
	// Free reports the bytes free on the disk that holds dir. Nil uses the
	// system's answer, where there is one.
	Free func(dir string) (uint64, bool)
	// Notify, if set, sends the owner a short note. kind names the note, so
	// the sender can send each kind at most once a day. Notes hold counts
	// only, never an address.
	Notify func(ctx context.Context, kind, subject, text string)

	kick chan struct{}
	once sync.Once
	// mu makes the size check and the new row one step, so copies saved
	// at the same time can't together go past the size limit.
	mu sync.Mutex
}

func (k *Keeper) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k *Keeper) log() *slog.Logger {
	if k.Log != nil {
		return k.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (k *Keeper) maxBytes() int64 {
	if k.MaxBytes > 0 {
		return k.MaxBytes
	}
	return DefaultMaxBytes
}

func (k *Keeper) keep() time.Duration {
	if k.Keep > 0 {
		return k.Keep
	}
	return DefaultKeep
}

func (k *Keeper) init() {
	k.once.Do(func() { k.kick = make(chan struct{}, 1) })
}

// Path returns the file of the copy with this id.
func (k *Keeper) Path(id string) string { return filepath.Join(k.Dir, "new", id+Ext) }

// Ext is the file extension of a safe copy.
const Ext = ".azcopy"

// share is the side of the mail whose share of the folder a copy counts
// toward. For a forward that is the customer, by the domain the relay
// proved for the mail, since anyone can write any envelope sender: a
// forward that proved none counts toward the part all such mail shares.
// The other kinds were sent by the owner, whose mail the relay checked, to
// the customer they name.
func share(c Copy) store.SafeShare {
	if c.Kind == KindForward {
		if c.Proven.Domain != "" {
			return c.Proven
		}
		return store.SafeShare{Addr: c.EnvFrom}
	}
	return store.SafeShare{Addr: c.Rcpt, Domain: c.Rcpt[strings.LastIndexByte(c.Rcpt, '@')+1:]}
}

// Save keeps c for the mail with this key and returns the copy's id. A copy
// already kept for the key is never written again: the try is only counted
// in its row.
func (k *Keeper) Save(ctx context.Context, c Copy, key string) (string, error) {
	k.init()
	if k.To == nil || k.Signer == nil {
		return "", errors.New("safe copy: no recovery key or no signing key")
	}
	if c.Stage != StageBuilt {
		// The relay's private result field is for its own sender only. A
		// built mail from the queue keeps it, sealed like the rest, so a
		// resend gets its ARC set as the first send did.
		_, c.Raw = authctx.Take(c.Raw)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	old, err := k.Index.SafeCopyFor(ctx, key)
	switch {
	case err == nil:
		// A copy is never written again, so what it holds stays what was
		// kept and every post of it has one body under one id. The row
		// counts the try, keeps the reason it gives now, and once a send
		// may have arrived, says so for good.
		return old.ID, k.Index.TouchSafeCopy(ctx, old.ID, c.Reason, c.MaybeSent)
	case !errors.Is(err, store.ErrNotFound):
		return "", err
	}
	if c.ID, err = store.NewSafeID(); err != nil {
		return "", err
	}
	c.Created = k.now().UTC()
	file, err := k.seal(c)
	if err != nil {
		return "", err
	}
	size := int64(len(file))
	if err := k.dirs(); err != nil {
		return "", err
	}
	if room, err := k.Index.SafeFits(ctx, share(c), size, k.maxBytes()); err != nil {
		return "", err
	} else if room != store.SafeRoomOK {
		k.full(ctx, room)
		return "", ErrFull
	}
	if free, ok := k.free(); ok && free < uint64(size)+MinFree {
		k.full(ctx, store.SafeRoomFull)
		return "", ErrFull
	}
	if err := k.write(c.ID, file); err != nil {
		return "", err
	}
	row := store.SafeCopy{ID: c.ID, Kind: c.Kind, Reason: c.Reason, Size: size, Created: c.Created, MaybeSent: c.MaybeSent, Content: Hash(c)}
	if k.Post != nil {
		row.Post, row.PostNext = store.SafePostPending, k.now()
	}
	if err := k.Index.AddSafeCopy(ctx, key, share(c), row); err != nil {
		os.Remove(k.Path(c.ID))
		if errors.Is(err, store.ErrDuplicate) {
			// Another handling of the same mail kept it first.
			if o, err := k.Index.SafeCopyFor(ctx, key); err == nil {
				return o.ID, nil
			}
		}
		return "", err
	}
	k.log().Warn("safe copy kept: the mail was not delivered, a sealed copy is on this server", "id", c.ID, "kind", c.Kind, "reason", c.Reason)
	k.queuePost(ctx, c.ID)
	return c.ID, nil
}

// full tells the owner that a copy could not be kept.
func (k *Keeper) full(ctx context.Context, room store.SafeRoom) {
	kind, why := "safe-full", "the safe copy folder is at its size limit (ALIASZERO_SAFE_MAX_MB) or the disk is nearly full"
	switch room {
	case store.SafeRoomSender, store.SafeRoomDomain:
		kind, why = "safe-share", "the customer this mail is from or to, or that customer's domain, already has its share of the safe copy folder, so one customer can't fill it"
	case store.SafeRoomUnproven:
		kind, why = "safe-unproven", "mail whose sender's domain was not proven already has its part of the safe copy folder, so mail that only claims a domain can't fill it"
	}
	k.log().Error("safe copy: not kept, " + why + ". Nothing was deleted to make room")
	if k.Notify != nil {
		k.Notify(ctx, kind, "A copy of undelivered mail could not be kept",
			"AliasZero could not keep a safe copy of a mail that was not delivered, because "+why+". Nothing was deleted to make room. "+
				"The mail itself is handled as without safe copy: its sender gets a bounce or tries again.\n\n"+
				"Run aliaszero safe list to see the copies kept so far, and aliaszero safe drop for those you no longer need.\n\n"+
				"You get this note at most once a day.\n")
	}
}

// Hash is the hex SHA-256 of what a resend of c sends: its id, kind,
// stage, envelope and mail. The index keeps only a blind index of it, so the
// server can check a resend file without being able to read the copy.
func Hash(c Copy) string {
	h := sha256.New()
	for _, f := range [][]byte{[]byte(c.ID), []byte(c.Kind), []byte(c.Stage), []byte(c.EnvFrom), []byte(c.Rcpt), c.Raw} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write(f)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (k *Keeper) queuePost(_ context.Context, _ string) {
	if k.Post == nil {
		return
	}
	select {
	case k.kick <- struct{}{}:
	default:
	}
}

// Delivered removes the copy kept for the mail with this key, if there is
// one: a later try of the same mail got through.
func (k *Keeper) Delivered(ctx context.Context, key string) {
	c, err := k.Index.SafeCopyFor(ctx, key)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			k.log().Error("safe copy: look up a copy", "err", err)
		}
		return
	}
	k.drop(ctx, c.ID)
	k.log().Info("safe copy removed: a later try of the same mail was delivered", "id", c.ID)
}

// Drop removes one copy, its file and its row.
func (k *Keeper) Drop(ctx context.Context, id string) error {
	if _, err := k.Index.SafeCopyByID(ctx, id); err != nil {
		return err
	}
	return k.drop(ctx, id)
}

func (k *Keeper) drop(ctx context.Context, id string) error {
	if err := os.Remove(k.Path(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		k.log().Error("safe copy: remove a file", "id", id, "err", err)
		return err
	}
	syncDir(filepath.Join(k.Dir, "new"))
	if err := k.Index.DropSafeCopy(ctx, id); err != nil {
		k.log().Error("safe copy: remove a row", "id", id, "err", err)
		return err
	}
	return nil
}

// Prune removes copies older than the keep time, files in new/ that have no
// row and are older than that too (left by a crash between the write and
// the row), and files left in tmp/ by a write that stopped more than 36
// hours ago, as maildir(5) says.
func (k *Keeper) Prune(ctx context.Context) int {
	n := 0
	cut := k.now().Add(-k.keep())
	for {
		old, err := k.Index.SafeCopiesBefore(ctx, cut, 200)
		if err != nil {
			k.log().Error("safe copy: cleanup", "err", err)
			break
		}
		removed := 0
		for _, c := range old {
			if k.drop(ctx, c.ID) == nil {
				removed++
			}
		}
		n += removed
		// A pass that could not remove every copy stops, so a file that
		// can't be removed does not hold the cleanup in a loop.
		if len(old) < 200 || removed < len(old) {
			break
		}
	}
	n += k.pruneOrphans(ctx, cut)
	ents, _ := os.ReadDir(filepath.Join(k.Dir, "tmp"))
	for _, e := range ents {
		if fi, err := e.Info(); err == nil && k.now().Sub(fi.ModTime()) > 36*time.Hour {
			os.Remove(filepath.Join(k.Dir, "tmp", e.Name()))
		}
	}
	if n > 0 {
		k.log().Info("safe copies past their keep time removed", "count", n)
	}
	return n
}

// pruneOrphans removes copy files older than cut that have no row. Files
// whose names are not copy names are left alone.
func (k *Keeper) pruneOrphans(ctx context.Context, cut time.Time) int {
	dir := filepath.Join(k.Dir, "new")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var ids []string
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), Ext)
		if !ok || !validID.MatchString(id) || !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().Before(cut) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0
	}
	have, err := k.Index.SafeCopyIDs(ctx, ids)
	if err != nil {
		return 0
	}
	n := 0
	for _, id := range ids {
		if !have[id] && os.Remove(k.Path(id)) == nil {
			n++
		}
	}
	if n > 0 {
		syncDir(dir)
	}
	return n
}

// Run posts pending copies and cleans up, until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	k.init()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	last := time.Time{}
	for {
		if k.Post != nil {
			k.PostDue(ctx)
		}
		if k.now().Sub(last) >= time.Hour {
			k.Prune(ctx)
			k.summary(ctx)
			last = k.now()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-k.kick:
		}
	}
}

// summary tells the owner, at most once a day, how many copies were kept
// in the last 24 hours.
func (k *Keeper) summary(ctx context.Context) {
	if k.Notify == nil {
		return
	}
	n, err := k.Index.SafeCountSince(ctx, k.now().Add(-24*time.Hour))
	if err != nil || n == 0 {
		return
	}
	k.Notify(ctx, "safe-summary", fmt.Sprintf("%d mail(s) were not delivered, sealed copies are kept", n),
		fmt.Sprintf("In the last 24 hours AliasZero kept %d sealed safe copies of mail it could not deliver. "+
			"Run aliaszero safe list on the server to see them, aliaszero safe open with your recovery key to read one, "+
			"and aliaszero safe resend to send one again.\n\nYou get this note at most once a day.\n", n))
}

// PostDue posts every copy whose post is due and returns how many the
// endpoint took. After three failures in a row it stops until the next
// round, so an endpoint that is down does not hold the keeper for long.
// After a 410 Gone answer nothing more is posted to that URL until the owner
// runs aliaszero safe repost or sets another URL.
func (k *Keeper) PostDue(ctx context.Context) int {
	if k.Post == nil || EndpointGone(k.Dir, k.Post.URL) {
		return 0
	}
	due, err := k.Index.DueSafePosts(ctx, k.now(), 50)
	if err != nil {
		k.log().Error("safe copy: list posts", "err", err)
		return 0
	}
	n, failed := 0, 0
	for _, c := range due {
		if ctx.Err() != nil || failed >= 3 {
			break
		}
		file, err := os.ReadFile(k.Path(c.ID))
		if err != nil {
			k.log().Error("safe copy: read a copy to post", "id", c.ID, "err", err)
			k.Index.SetSafePost(ctx, c.ID, store.SafePostStopped, c.PostTry, time.Time{})
			continue
		}
		res := k.Post.Send(ctx, c.ID, file, k.now())
		switch res {
		case PostTaken:
			n++
			failed = 0
			k.Index.SetSafePost(ctx, c.ID, store.SafePostDone, c.PostTry+1, time.Time{})
			if k.PostOnly {
				if err := os.Remove(k.Path(c.ID)); err == nil {
					syncDir(filepath.Join(k.Dir, "new"))
					k.Index.SafeLocalGone(ctx, c.ID)
				}
			}
			k.log().Info("safe copy posted to your endpoint", "id", c.ID)
		case PostGone:
			// The copy stays pending, so it is posted once the endpoint is
			// turned on again.
			if err := markGone(k.Dir, k.Post.URL); err != nil {
				k.log().Error("safe copy: record the 410 answer", "err", err)
			}
			k.log().Error("safe copy: your endpoint answered 410 Gone, so no more copies are posted to it. They stay on this server. aliaszero safe repost turns posts on again", "id", c.ID)
			if k.Notify != nil {
				k.Notify(ctx, "safe-gone", "Safe copies are no longer posted to your endpoint",
					"Your endpoint for safe copies (ALIASZERO_SAFE_URL) answered 410 Gone, which asks AliasZero to stop "+
						"posting to it. The copies stay on the server. Once the endpoint works again, run aliaszero safe repost "+
						"on the server, or set another ALIASZERO_SAFE_URL.\n\nYou get this note at most once a day.\n")
			}
			return n
		default:
			failed++
			next, ok := RetryAfter(c.PostTry + 1)
			if !ok {
				k.Index.SetSafePost(ctx, c.ID, store.SafePostStopped, c.PostTry+1, time.Time{})
				k.log().Error("safe copy: your endpoint did not take the copy after every retry. The copy stays on this server", "id", c.ID)
				continue
			}
			k.Index.SetSafePost(ctx, c.ID, store.SafePostPending, c.PostTry+1, k.now().Add(next))
			k.log().Warn("safe copy: your endpoint did not take the copy, it is tried again", "id", c.ID, "in", next.String())
		}
	}
	return n
}

// goneFile records a 410 Gone answer from the endpoint, with the URL's hash,
// so a new URL is posted to again.
const goneFile = "endpoint-gone"

func urlTag(u string) string {
	sum := sha256.Sum256([]byte(u))
	return hex.EncodeToString(sum[:])
}

// EndpointGone reports whether the endpoint at url answered 410 Gone and
// posts to it are stopped.
func EndpointGone(dir, url string) bool {
	b, err := os.ReadFile(filepath.Join(dir, goneFile))
	return err == nil && strings.TrimSpace(string(b)) == urlTag(url)
}

func markGone(dir, url string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, goneFile), []byte(urlTag(url)+"\n"), 0o600)
}

// ClearGone turns posts on again after a 410 Gone answer.
func ClearGone(dir string) error {
	err := os.Remove(filepath.Join(dir, goneFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (k *Keeper) free() (uint64, bool) {
	if k.Free != nil {
		return k.Free(k.Dir)
	}
	return diskFree(k.Dir)
}

// seal turns c into a signed, sealed file.
func (k *Keeper) seal(c Copy) ([]byte, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	env, err := pqc.Seal(k.To, pqc.PurposeSafeCopy, payload, k.now())
	if err != nil {
		return nil, err
	}
	sig, err := k.Signer.Sign(pqc.ContextSafeCopy, env)
	if err != nil {
		return nil, err
	}
	return Encode(sig, env), nil
}

// dirs makes the folder with its tmp/ and new/ when they are missing.
func (k *Keeper) dirs() error {
	made := false
	for _, d := range []string{k.Dir, filepath.Join(k.Dir, "tmp"), filepath.Join(k.Dir, "new")} {
		if _, err := os.Stat(d); err == nil {
			continue
		}
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		made = true
	}
	if made {
		// A new folder's own entry is on disk only once its parent is
		// fsynced (fsync(2)).
		syncDir(filepath.Dir(k.Dir))
		syncDir(k.Dir)
	}
	return nil
}

// write stores a file the maildir way.
func (k *Keeper) write(id string, file []byte) error {
	tmpDir, newDir := filepath.Join(k.Dir, "tmp"), filepath.Join(k.Dir, "new")
	if err := k.dirs(); err != nil {
		return err
	}
	tmp := filepath.Join(tmpDir, fmt.Sprintf("%s.%d", id, k.now().UnixNano()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(file)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, k.Path(id)); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(newDir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// File layout: a magic line, the signature file (three lines, see
// pqc.SigningKey.Sign) over the envelope, then the pqc envelope.
const magic = "aliaszero safe copy v1\n"

// Encode puts a signature and an envelope into one file.
func Encode(sig, env []byte) []byte {
	var b bytes.Buffer
	b.WriteString(magic)
	b.Write(sig)
	if !bytes.HasSuffix(sig, []byte("\n")) {
		b.WriteByte('\n')
	}
	b.Write(env)
	return b.Bytes()
}

// ErrNotCopy means a file is not a safe copy.
var ErrNotCopy = errors.New("not an aliaszero safe copy")

// Decode splits a file into its signature and envelope.
func Decode(file []byte) (sig, env []byte, err error) {
	rest, ok := bytes.CutPrefix(file, []byte(magic))
	if !ok {
		return nil, nil, ErrNotCopy
	}
	end := 0
	for i := 0; i < 3; i++ {
		j := bytes.IndexByte(rest[end:], '\n')
		if j < 0 {
			return nil, nil, ErrNotCopy
		}
		end += j + 1
	}
	return rest[:end], rest[end:], nil
}

// Open checks a copy's signature with the server's key and opens it with the
// offline recovery key. id, when not empty, must be the id inside, so a copy
// can't be passed off under another copy's name.
func Open(file []byte, id string, key *pqc.RecipientKey, signer *pqc.VerifyKey) (Copy, error) {
	var c Copy
	sig, env, err := Decode(file)
	if err != nil {
		return c, err
	}
	if signer == nil {
		return c, errors.New("safe copy: no key to check the signature with")
	}
	if err := signer.Verify(pqc.ContextSafeCopy, env, sig); err != nil {
		return c, fmt.Errorf("safe copy signature: %w", err)
	}
	payload, err := pqc.Open(key, pqc.PurposeSafeCopy, env)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return c, fmt.Errorf("safe copy: %w", err)
	}
	if err := c.Check(); err != nil {
		return c, err
	}
	if id != "" && !strings.EqualFold(c.ID, id) {
		return c, fmt.Errorf("safe copy: the file is named %s but holds copy %s", id, c.ID)
	}
	return c, nil
}

// validID is the form of a copy's id: 16 lower case hex characters.
var validID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ValidID reports whether id has the form of a copy's id.
func ValidID(id string) bool { return validID.MatchString(id) }

// Check refuses a copy whose id, kind, stage or reason is not one this
// version writes, so a crafted file can't name a path or an unknown kind.
func (c Copy) Check() error {
	known := func(v string, ok ...string) bool {
		for _, o := range ok {
			if v == o {
				return true
			}
		}
		return false
	}
	switch {
	case !validID.MatchString(c.ID):
		return errors.New("safe copy: the id inside is not a copy id")
	case !known(c.Kind, KindForward, KindReply, KindStart, KindQueued):
		return fmt.Errorf("safe copy: unknown kind %q", c.Kind)
	case !known(c.Stage, StageReceived, StageBuilt):
		return fmt.Errorf("safe copy: unknown stage %q", c.Stage)
	case !known(c.Reason, ReasonRefused, ReasonWaiting, ReasonGivenUp):
		return fmt.Errorf("safe copy: unknown reason %q", c.Reason)
	}
	return nil
}
