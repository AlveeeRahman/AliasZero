//go:build !unix

package main

import (
	"errors"
	"os/exec"
)

func fileOwner(p string) (int, int, bool)       { return 0, 0, false }
func setCredential(cmd *exec.Cmd, uid, gid int) {}
func dropTo(uid, gid int) error                 { return errors.New("not supported") }
