// Package safecopy keeps a sealed copy of mail AliasZero had in hand and
// could not deliver, so the owner never loses it. It is off unless
// ALIASZERO_SAFE_COPY is set.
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
// One copy is kept per mail. A retry of the same mail updates it, and once
// a retry gets through, the copy is removed.
package safecopy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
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
}

// Index is where the index rows live. *store.Store is one.
type Index interface {
	SafeCopyFor(ctx context.Context, key string) (store.SafeCopy, error)
	SafeCopyByID(ctx context.Context, id string) (store.SafeCopy, error)
	SafeFits(ctx context.Context, other string, size, maxBytes int64) (bool, error)
	AddSafeCopy(ctx context.Context, key, other string, c store.SafeCopy) error
	TouchSafeCopy(ctx context.Context, id, reason string, size int64) error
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

	kick chan struct{}
	once sync.Once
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

// other is the address on the other side, whose domain's share a copy
// counts toward.
func other(c Copy) string {
	if c.Kind == KindForward {
		return c.EnvFrom
	}
	return c.Rcpt
}

// Save keeps c for the mail with this key and returns the copy's id. A copy
// already kept for the key is written again only when the reason changed,
// and otherwise only counted.
func (k *Keeper) Save(ctx context.Context, c Copy, key string) (string, error) {
	k.init()
	if k.To == nil || k.Signer == nil {
		return "", errors.New("safe copy: no recovery key or no signing key")
	}
	// The relay's private result field is for its own sender only.
	_, c.Raw = authctx.Take(c.Raw)
	old, err := k.Index.SafeCopyFor(ctx, key)
	switch {
	case err == nil:
		if old.Reason == c.Reason {
			return old.ID, k.Index.TouchSafeCopy(ctx, old.ID, old.Reason, old.Size)
		}
		c.ID, c.Created = old.ID, old.Created
		file, err := k.seal(c)
		if err != nil {
			return "", err
		}
		if err := k.write(c.ID, file); err != nil {
			return "", err
		}
		if err := k.Index.TouchSafeCopy(ctx, c.ID, c.Reason, int64(len(file))); err != nil {
			return "", err
		}
		if k.Post != nil {
			// The endpoint gets the copy with its new reason too.
			k.Index.SetSafePost(ctx, c.ID, store.SafePostPending, 0, k.now())
		}
		k.log().Warn("safe copy kept again with a new reason", "id", c.ID, "kind", c.Kind, "reason", c.Reason)
		k.queuePost(ctx, c.ID)
		return c.ID, nil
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
	if err := os.MkdirAll(k.Dir, 0o700); err != nil {
		return "", err
	}
	if ok, err := k.Index.SafeFits(ctx, other(c), size, k.maxBytes()); err != nil {
		return "", err
	} else if !ok {
		return "", ErrFull
	}
	if free, ok := k.free(); ok && free < uint64(size)+MinFree {
		return "", ErrFull
	}
	if err := k.write(c.ID, file); err != nil {
		return "", err
	}
	row := store.SafeCopy{ID: c.ID, Kind: c.Kind, Reason: c.Reason, Size: size, Created: c.Created}
	if k.Post != nil {
		row.Post, row.PostNext = store.SafePostPending, k.now()
	}
	if err := k.Index.AddSafeCopy(ctx, key, other(c), row); err != nil {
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
	k.drop(ctx, id)
	return nil
}

func (k *Keeper) drop(ctx context.Context, id string) {
	if err := os.Remove(k.Path(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		k.log().Error("safe copy: remove a file", "id", id, "err", err)
		return
	}
	syncDir(filepath.Join(k.Dir, "new"))
	if err := k.Index.DropSafeCopy(ctx, id); err != nil {
		k.log().Error("safe copy: remove a row", "id", id, "err", err)
	}
}

// Prune removes copies older than the keep time, and files left in tmp/
// by a write that stopped more than 36 hours ago, as maildir(5) says.
func (k *Keeper) Prune(ctx context.Context) int {
	n := 0
	for {
		old, err := k.Index.SafeCopiesBefore(ctx, k.now().Add(-k.keep()), 200)
		if err != nil {
			k.log().Error("safe copy: cleanup", "err", err)
			break
		}
		for _, c := range old {
			k.drop(ctx, c.ID)
			n++
		}
		if len(old) < 200 {
			break
		}
	}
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

// PostDue posts every copy whose post is due and returns how many the
// endpoint took.
func (k *Keeper) PostDue(ctx context.Context) int {
	due, err := k.Index.DueSafePosts(ctx, k.now(), 50)
	if err != nil {
		k.log().Error("safe copy: list posts", "err", err)
		return 0
	}
	n := 0
	for _, c := range due {
		if ctx.Err() != nil {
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
			k.Index.SetSafePost(ctx, c.ID, store.SafePostDone, c.PostTry+1, time.Time{})
			if k.PostOnly {
				if err := os.Remove(k.Path(c.ID)); err == nil {
					syncDir(filepath.Join(k.Dir, "new"))
					k.Index.SafeLocalGone(ctx, c.ID)
				}
			}
			k.log().Info("safe copy posted to your endpoint", "id", c.ID)
		case PostGone:
			k.Index.SetSafePost(ctx, c.ID, store.SafePostStopped, c.PostTry+1, time.Time{})
			k.log().Error("safe copy: your endpoint answered 410 Gone, so copies are no longer posted to it. The copy stays on this server", "id", c.ID)
		default:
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

// write stores a file the maildir way.
func (k *Keeper) write(id string, file []byte) error {
	tmpDir, newDir := filepath.Join(k.Dir, "tmp"), filepath.Join(k.Dir, "new")
	for _, d := range []string{k.Dir, tmpDir, newDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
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
	if id != "" && !strings.EqualFold(c.ID, id) {
		return c, fmt.Errorf("safe copy: the file is named %s but holds copy %s", id, c.ID)
	}
	return c, nil
}
