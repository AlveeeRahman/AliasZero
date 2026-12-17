//go:build unix

package keystore

import (
	"errors"
	"os"
	"syscall"
)

// ErrRunning means another process, normally the service, holds the
// database lock.
var ErrRunning = errors.New("the aliaszero service is running, stop it first: sudo systemctl stop aliaszero")

// Lock takes the lock next to the database. The service holds it while it
// runs. Key rotation takes it too, so it never changes the database or the
// key under a running service. Restore writes to a new folder and needs no
// lock. The file is made readable by all, so a lock file root made never
// keeps the service from starting.
func Lock(dbPath string) (release func(), err error) {
	f, err := os.OpenFile(dbPath+".lock", os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0o644) // the umask may have taken read access away
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrRunning
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
