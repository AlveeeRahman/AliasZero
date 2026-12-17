package keystore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
)

// WriteFile stores the ring at path with mode 0400, owned by uid:gid (-1
// keeps the current user). It writes a new file and renames it into place,
// so a crash leaves the old ring or the new one, never half of one.
func WriteFile(path string, r seal.Ring, uid, gid int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".data-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o400); err != nil {
		tmp.Close()
		return err
	}
	if uid >= 0 || gid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(r.Marshal()); err != nil {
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
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	_ = d.Sync()
	return nil
}

// WriteCredential encrypts the ring with systemd-creds into path, as root
// only, mode 0600.
func WriteCredential(c Creds, path string, r seal.Ring) error {
	if c == nil {
		return errors.New("systemd-creds is not available")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".new"
	os.Remove(tmp)
	if err := c.Encrypt(CredName, r.Marshal(), tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	back, err := c.Decrypt(CredName, tmp)
	if err != nil || !bytes.Equal(back, r.Marshal()) {
		os.Remove(tmp)
		return fmt.Errorf("the new credential did not read back the same, nothing changed: %v", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// DropIn is the unit drop-in that hands the credential to the service.
const DropIn = "/etc/systemd/system/aliaszero.service.d/10-aliaszero-data-key.conf"

// DropInText is the drop-in's content for a credential at credPath.
func DropInText(credPath string) string {
	return "# Written by aliaszero key init or key migrate.\n" +
		"# systemd decrypts the database key and hands it to the service in\n" +
		"# $CREDENTIALS_DIRECTORY, in memory that is not swapped out where the system\n" +
		"# allows it. The key is never written to disk unencrypted.\n" +
		"[Service]\n" +
		"LoadCredentialEncrypted=" + CredName + ":" + credPath + "\n"
}

// WriteDropIn writes the drop-in and asks systemd to read it again.
func WriteDropIn(c Creds, path, credPath string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(DropInText(credPath)), 0o644); err != nil {
		return err
	}
	return c.Reload()
}
