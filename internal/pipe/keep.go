package pipe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Kept policies are written to disk so that a restart does not forget them.
// RFC 8461 section 3.3 has a sender keep using a cached MTA-STS policy until
// it runs out when a new one can't be found. If the cache lived only in
// memory, every restart (an upgrade, a reboot) would make each known domain
// new again, and someone blocking DNS at that moment could make mail to it
// go unsealed. Each file holds the time of the fetch and the TXT id it was
// fetched for, then the policy exactly as it was served.
//
// Only lookups for mail this server sends save a policy (WithKeep). A
// stranger can make the server look up any domain by sending it mail, so
// lookups for incoming mail only read what is kept and never add to it.

// MaxKept bounds how many policies are written to disk.
const MaxKept = 10000

// maxKeptSize bounds one kept file. A real policy with two sealing keys is
// a few kilobytes.
const maxKeptSize = 20 << 10

type keepKey struct{}

// WithKeep marks a lookup made for mail this server sends, whose policy may
// be kept on disk.
func WithKeep(ctx context.Context) context.Context { return context.WithValue(ctx, keepKey{}, true) }

func keeping(ctx context.Context) bool { v, _ := ctx.Value(keepKey{}).(bool); return v }

func (r *Resolver) keptPath(domain string) string {
	// domain passed hostName, so it is a safe file name. A name too long
	// for a file name is kept under its hash.
	if len(domain) > 200 {
		s := sha256.Sum256([]byte(domain))
		domain = "h-" + hex.EncodeToString(s[:16])
	}
	return filepath.Join(r.Keep, domain+".txt")
}

// loadKept returns the policy kept on disk for domain as a cache entry, if
// there is one that has not run out. A file is never deleted here: a wrong
// clock at boot must not throw kept policies away, and a newer file written
// meanwhile must not be lost. saveKept replaces it, and pruneKept clears
// old ones.
func (r *Resolver) loadKept(domain string, now time.Time) (entry, bool) {
	if r.Keep == "" {
		return entry{}, false
	}
	b, err := os.ReadFile(r.keptPath(domain))
	if err != nil || len(b) > maxKeptSize+256 {
		return entry{}, false
	}
	fetched, id, body, ok := parseKept(b)
	if !ok {
		return entry{}, false
	}
	p, err := ParsePolicy(body)
	if err != nil || !r.policyFor(p, domain) {
		return entry{}, false
	}
	stale := fetched.Add(p.MaxAge)
	if fetched.After(now.Add(time.Minute)) || !now.Before(stale) {
		return entry{}, false
	}
	return entry{policy: p, signalID: id, stale: stale}, true
}

func parseKept(b []byte) (time.Time, string, []byte, bool) {
	l1, rest, ok1 := bytes.Cut(b, []byte("\n"))
	l2, body, ok2 := bytes.Cut(rest, []byte("\n"))
	ts, c1 := strings.CutPrefix(string(l1), "fetched: ")
	id, c2 := strings.CutPrefix(string(l2), "id: ")
	if !ok1 || !ok2 || !c1 || !c2 {
		return time.Time{}, "", nil, false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return time.Time{}, "", nil, false
	}
	return time.Unix(sec, 0), id, body, true
}

// saveKept writes a freshly fetched policy to disk. A failure only costs the
// protection across a restart, so it is logged and nothing else.
func (r *Resolver) saveKept(ctx context.Context, domain, id string, body []byte, now time.Time) {
	if r.Keep == "" || !keeping(ctx) || len(body) > maxKeptSize {
		return
	}
	if err := os.MkdirAll(r.Keep, 0o700); err != nil {
		r.log().Warn("pipe: could not keep the policy on disk", "domain", domain, "err", err)
		return
	}
	path := r.keptPath(domain)
	if _, err := os.Stat(path); err != nil {
		if n := r.pruneKept(now); n >= MaxKept {
			r.log().Warn("pipe: no room to keep more policies on disk", "domain", domain, "kept", n)
			return
		}
	}
	b := append(fmt.Appendf(nil, "fetched: %d\nid: %s\n", now.Unix(), id), body...)
	f, err := os.CreateTemp(r.Keep, ".tmp-*")
	if err == nil {
		_, err = f.Write(b)
		if err == nil {
			// Synced before the rename, so a power cut can't leave an
			// empty file in place of a good one.
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(f.Name(), path)
		}
		if err != nil {
			os.Remove(f.Name())
		}
	}
	if err != nil {
		r.log().Warn("pipe: could not keep the policy on disk", "domain", domain, "err", err)
	}
}

// pruneKept removes kept files that have run out and temporary files left
// by a crash, when the folder is close to full. It returns how many kept
// files remain.
func (r *Resolver) pruneKept(now time.Time) int {
	ents, err := os.ReadDir(r.Keep)
	if err != nil || len(ents) < MaxKept*9/10 {
		return len(ents)
	}
	n := 0
	for _, e := range ents {
		path := filepath.Join(r.Keep, e.Name())
		if strings.HasPrefix(e.Name(), ".tmp-") {
			if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > time.Hour {
				os.Remove(path)
				continue
			}
		}
		if b, err := os.ReadFile(path); err == nil {
			if fetched, _, body, ok := parseKept(b); ok {
				if p, err := ParsePolicy(body); err == nil && now.Before(fetched.Add(p.MaxAge)) && !fetched.After(now.Add(time.Minute)) {
					n++
					continue
				}
			}
		}
		os.Remove(path)
	}
	return n
}
