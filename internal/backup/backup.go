// Package backup writes and restores AliasZero backups and the recovery copy
// of the key ring.
//
// A backup is the database and the key ring, sealed in a pqc envelope to the
// operator's offline recovery key (ML-KEM-1024 + P-384), then signed with
// the server's ML-DSA-87 key. Only the offline key opens it, and restore
// checks the signature before it opens anything.
//
// The recovery copy is the key ring alone, sealed and signed the same way.
// The service rewrites it on every start, next to the database, so a copy of
// the database folder always carries a key that only the offline key opens.
package backup

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/pqc"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
)

// Snapshotter writes a consistent copy of the database to a path.
type Snapshotter interface {
	Snapshot(ctx context.Context, path string) error
}

const (
	payloadMagic = "aliaszero backup v1\n"
	// Ext is the backup file extension. The signature is the same name with
	// SigExt added.
	Ext    = ".azbackup"
	SigExt = ".sig"
	// RecoveryName is the recovery copy's file name, next to the database.
	RecoveryName = "data-key.recovery"
)

// Make writes one backup into dir and returns its path.
func Make(ctx context.Context, db Snapshotter, ring seal.Ring, to *pqc.RecipientPublic, signer *pqc.SigningKey, dir string, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	snap := filepath.Join(dir, ".snapshot-"+fmt.Sprint(now.UnixNano()))
	defer os.Remove(snap)
	if err := db.Snapshot(ctx, snap); err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	dbBytes, err := os.ReadFile(snap)
	if err != nil {
		return "", err
	}
	rb := ring.Marshal()
	var p bytes.Buffer
	p.WriteString(payloadMagic)
	binary.Write(&p, binary.BigEndian, uint32(len(rb)))
	p.Write(rb)
	binary.Write(&p, binary.BigEndian, uint64(len(dbBytes)))
	p.Write(dbBytes)
	env, err := pqc.Seal(to, pqc.PurposeBackup, p.Bytes(), now)
	if err != nil {
		return "", err
	}
	sig, err := signer.Sign(pqc.ContextBackup, env)
	if err != nil {
		return "", err
	}
	name := filepath.Join(dir, "aliaszero-"+now.UTC().Format("20060102T150405Z")+Ext)
	if err := writeAtomic(name, env, 0o600); err != nil {
		return "", err
	}
	if err := writeAtomic(name+SigExt, sig, 0o600); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// Prune keeps the newest keep backups in dir and removes the rest, with
// their signatures. keep below 1 keeps all.
func Prune(dir string, keep int) (int, error) {
	if keep < 1 {
		return 0, nil
	}
	list, err := List(dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := 0; i < len(list)-keep; i++ {
		if os.Remove(list[i]) == nil {
			n++
		}
		os.Remove(list[i] + SigExt)
	}
	return n, nil
}

// List returns the backups in dir, oldest first.
func List(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "aliaszero-") && strings.HasSuffix(e.Name(), Ext) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// Errors from Restore.
var (
	ErrNoSignature = errors.New("backup: no signature file next to the backup")
	ErrExists      = errors.New("backup: the restore target already exists, restore never overwrites")
)

// Opened is the content of a backup.
type Opened struct {
	Ring    seal.Ring
	DB      []byte
	Created time.Time
}

// Open checks the signature, unless signer is nil, then opens the backup.
func Open(path string, k *pqc.RecipientKey, signer *pqc.VerifyKey) (Opened, error) {
	env, err := os.ReadFile(path)
	if err != nil {
		return Opened{}, err
	}
	if signer != nil {
		sig, err := os.ReadFile(path + SigExt)
		if errors.Is(err, os.ErrNotExist) {
			return Opened{}, ErrNoSignature
		}
		if err != nil {
			return Opened{}, err
		}
		if err := signer.Verify(pqc.ContextBackup, env, sig); err != nil {
			return Opened{}, err
		}
	}
	h, err := pqc.ReadHeader(env)
	if err != nil {
		return Opened{}, err
	}
	p, err := pqc.Open(k, pqc.PurposeBackup, env)
	if err != nil {
		return Opened{}, err
	}
	r := bytes.NewReader(p)
	m := make([]byte, len(payloadMagic))
	if _, err := io.ReadFull(r, m); err != nil || string(m) != payloadMagic {
		return Opened{}, errors.New("backup: unknown payload")
	}
	var rl uint32
	if err := binary.Read(r, binary.BigEndian, &rl); err != nil || int64(rl) > int64(r.Len()) {
		return Opened{}, errors.New("backup: damaged payload")
	}
	rb := make([]byte, rl)
	io.ReadFull(r, rb)
	ring, err := seal.ParseRing(rb)
	if err != nil {
		return Opened{}, fmt.Errorf("backup: key ring: %w", err)
	}
	var dl uint64
	if err := binary.Read(r, binary.BigEndian, &dl); err != nil || dl != uint64(r.Len()) {
		return Opened{}, errors.New("backup: damaged payload")
	}
	db := make([]byte, dl)
	io.ReadFull(r, db)
	return Opened{Ring: ring, DB: db, Created: h.Created}, nil
}

// Restore opens a backup and writes the database to dbPath and the key ring
// to keyPath, both mode 0600. It refuses when either exists.
func Restore(path string, k *pqc.RecipientKey, signer *pqc.VerifyKey, dbPath, keyPath string) (Opened, error) {
	for _, p := range []string{dbPath, keyPath} {
		if _, err := os.Stat(p); err == nil {
			return Opened{}, fmt.Errorf("%w: %s", ErrExists, p)
		}
	}
	o, err := Open(path, k, signer)
	if err != nil {
		return Opened{}, err
	}
	if err := writeAtomic(keyPath, o.Ring.Marshal(), 0o600); err != nil {
		return Opened{}, err
	}
	if err := writeAtomic(dbPath, o.DB, 0o600); err != nil {
		os.Remove(keyPath)
		return Opened{}, err
	}
	return o, nil
}

// WriteRecovery writes the recovery copy of the ring to path, with its
// signature next to it.
func WriteRecovery(path string, ring seal.Ring, to *pqc.RecipientPublic, signer *pqc.SigningKey, now time.Time) error {
	env, err := pqc.Seal(to, pqc.PurposeRecovery, ring.Marshal(), now)
	if err != nil {
		return err
	}
	sig, err := signer.Sign(pqc.ContextRecovery, env)
	if err != nil {
		return err
	}
	if err := writeAtomic(path, env, 0o600); err != nil {
		return err
	}
	return writeAtomic(path+SigExt, sig, 0o600)
}

// OpenRecovery checks the signature, unless signer is nil, and returns the
// ring in a recovery copy.
func OpenRecovery(path string, k *pqc.RecipientKey, signer *pqc.VerifyKey) (seal.Ring, error) {
	env, err := os.ReadFile(path)
	if err != nil {
		return seal.Ring{}, err
	}
	if signer != nil {
		sig, err := os.ReadFile(path + SigExt)
		if errors.Is(err, os.ErrNotExist) {
			return seal.Ring{}, ErrNoSignature
		}
		if err != nil {
			return seal.Ring{}, err
		}
		if err := signer.Verify(pqc.ContextRecovery, env, sig); err != nil {
			return seal.Ring{}, err
		}
	}
	p, err := pqc.Open(k, pqc.PurposeRecovery, env)
	if err != nil {
		return seal.Ring{}, err
	}
	return seal.ParseRing(p)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
