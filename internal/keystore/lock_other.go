//go:build !unix

package keystore

import "errors"

// ErrRunning means another process holds the database lock.
var ErrRunning = errors.New("the aliaszero service is running, stop it first")

// Lock is a no-op where flock is missing.
func Lock(dbPath string) (release func(), err error) { return func() {}, nil }
