// Package keystore finds, makes and stores the database key ring, away from
// the database.
//
// The ring is looked for in this order, and the first place that has one
// wins:
//
//  1. a systemd credential the service was started with
//     ($CREDENTIALS_DIRECTORY/aliaszero-data-key)
//  2. ALIASZERO_DATA_KEY
//  3. ALIASZERO_DATA_KEY_FILE, when it is set
//  4. the encrypted credential file /etc/aliaszero/data-key.cred, which only
//     root can open, through systemd-creds
//  5. /etc/aliaszero/data.key
//  6. aliaszero.key next to the database, where AliasZero 1.x kept it
//
// Places 1 and 4 are the same key: systemd decrypts the file in place 4 and
// hands it to the service as place 1.
package keystore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
)

// Where the ring was found.
type Kind string

const (
	KindCredential Kind = "encrypted system credential"
	KindEnv        Kind = "ALIASZERO_DATA_KEY"
	KindFile       Kind = "key file"
	KindLegacy     Kind = "key file next to the database (1.x place)"
)

// Default places.
const (
	CredName    = "aliaszero-data-key"
	CredFile    = "/etc/aliaszero/data-key.cred"
	DefaultFile = "/etc/aliaszero/data.key"
	LegacyName  = "aliaszero.key"
)

// Options says where to look. Empty fields are skipped.
type Options struct {
	CredentialsDir string // $CREDENTIALS_DIRECTORY
	EnvKey         string // ALIASZERO_DATA_KEY
	KeyFile        string // ALIASZERO_DATA_KEY_FILE
	CredFile       string // usually CredFile
	DefaultFile    string // usually DefaultFile
	DBPath         string // the legacy file is next to it
	Creds          Creds  // nil when systemd-creds can't be used
}

// Standard fills in the default places.
func Standard(dbPath, envKey, keyFile string, creds Creds) Options {
	return Options{
		CredentialsDir: os.Getenv("CREDENTIALS_DIRECTORY"),
		EnvKey:         envKey,
		KeyFile:        keyFile,
		CredFile:       CredFile,
		DefaultFile:    DefaultFile,
		DBPath:         dbPath,
		Creds:          creds,
	}
}

// LegacyPath is where AliasZero 1.x kept the key.
func (o Options) LegacyPath() string {
	if o.DBPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(o.DBPath), LegacyName)
}

// Found is a ring and where it came from.
type Found struct {
	Ring seal.Ring
	Kind Kind
	Path string
}

// ErrNoKey means no place has a ring.
var ErrNoKey = errors.New("no database key")

// ErrNeedRoot means the ring is in the encrypted credential file and this
// process can't open it.
var ErrNeedRoot = errors.New("the database key is an encrypted system credential that only root can open, run this with sudo")

func exists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

// Locate finds the ring.
func Locate(o Options) (Found, error) {
	if o.CredentialsDir != "" {
		p := filepath.Join(o.CredentialsDir, CredName)
		if data, err := os.ReadFile(p); err == nil {
			r, err := seal.ParseRing(data)
			if err != nil {
				return Found{}, fmt.Errorf("credential %s: %w", CredName, err)
			}
			return Found{r, KindCredential, o.CredFile}, nil
		}
	}
	if o.EnvKey != "" {
		r, err := seal.ParseRing([]byte(o.EnvKey))
		if err != nil {
			return Found{}, fmt.Errorf("ALIASZERO_DATA_KEY: %w", err)
		}
		return Found{r, KindEnv, ""}, nil
	}
	if o.KeyFile != "" {
		if !exists(o.KeyFile) {
			return Found{}, fmt.Errorf("%w at %s (ALIASZERO_DATA_KEY_FILE)", ErrNoKey, o.KeyFile)
		}
		return readFile(o.KeyFile, KindFile)
	}
	if exists(o.CredFile) {
		if o.Creds == nil {
			return Found{}, ErrNeedRoot
		}
		data, err := o.Creds.Decrypt(CredName, o.CredFile)
		if errors.Is(err, ErrNeedRoot) {
			return Found{}, ErrNeedRoot
		}
		if err != nil {
			return Found{}, fmt.Errorf("decrypt %s: %w", o.CredFile, err)
		}
		r, err := seal.ParseRing(data)
		if err != nil {
			return Found{}, fmt.Errorf("%s: %w", o.CredFile, err)
		}
		return Found{r, KindCredential, o.CredFile}, nil
	}
	if exists(o.DefaultFile) {
		return readFile(o.DefaultFile, KindFile)
	}
	if exists(o.LegacyPath()) {
		return readFile(o.LegacyPath(), KindLegacy)
	}
	return Found{}, ErrNoKey
}

// readFile reads a ring file and refuses one that other users can read, the
// same check AliasZero 1.x made.
func readFile(p string, k Kind) (Found, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return Found{}, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return Found{}, fmt.Errorf("data key file %s can be read by other users (mode %v), run: chmod 600 %s", p, fi.Mode().Perm(), p)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return Found{}, err
	}
	r, err := seal.ParseRing(data)
	if err != nil {
		return Found{}, fmt.Errorf("%s: %w", p, err)
	}
	return Found{r, k, p}, nil
}

// LoadForServe finds the ring for the service. A new ring is made only when
// there is no database yet, because a new key could never open an old
// database. It is written to ALIASZERO_DATA_KEY_FILE when that is set,
// otherwise to /etc/aliaszero/data.key when the service can write there.
// created reports whether a new ring was made.
func LoadForServe(o Options) (f Found, created bool, err error) {
	f, err = Locate(o)
	if !errors.Is(err, ErrNoKey) {
		return f, false, err
	}
	if exists(o.DBPath) {
		return Found{}, false, fmt.Errorf("%w for the database at %s. Restore the key from your backup or the recovery copy (docs/RECOVERY.md). A new key would never open this database, so none is made", ErrNoKey, o.DBPath)
	}
	target := o.KeyFile
	if target == "" {
		target = o.DefaultFile
	}
	r := seal.NewRandomRing()
	if err := WriteFile(target, r, -1, -1); err != nil {
		return Found{}, false, fmt.Errorf("%w yet and %s can't be written (%v). Run: sudo aliaszero key init. Or set ALIASZERO_DATA_KEY_FILE to a path outside the database folder", ErrNoKey, target, err)
	}
	return Found{r, KindFile, target}, true, nil
}
