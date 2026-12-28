package box

import (
	"os"
	"syscall"
	"unsafe"
)

// maxData is what the box may hold in memory. The worst mail measured needs
// about half of it.
const maxData = 448 << 20

// confine gives up what cleaning a mail does not need. Each step is one more
// lock around code that is already memory safe, so a kernel without one of
// them does not stop the mail. It returns whether files and network are shut.
func confine() bool {
	// If the server ever runs short of memory, the box goes first.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0)
	for what, n := range map[int]uint64{
		syscall.RLIMIT_DATA:  maxData,
		syscall.RLIMIT_CPU:   40,
		syscall.RLIMIT_FSIZE: 0,
		syscall.RLIMIT_CORE:  0,
	} {
		_ = syscall.Setrlimit(what, &syscall.Rlimit{Cur: n, Max: n})
	}
	return landlock()
}

const (
	sysLandlockCreate   = 444 // the same number on every architecture
	sysLandlockRestrict = 446
	prSetNoNewPrivs     = 38
)

// landlock takes away every file and every TCP port. The rules are empty, so
// nothing is allowed. It needs Linux 5.13, and 6.7 for the ports.
func landlock() bool {
	abi, _, e := syscall.Syscall(sysLandlockCreate, 0, 0, 1) // asks for the version
	if e != 0 {
		return false
	}
	rules := struct{ files, ports uint64 }{files: 1<<13 - 1} // version 1
	size := unsafe.Sizeof(rules.files)
	if abi >= 2 {
		rules.files |= 1 << 13 // rename across folders
	}
	if abi >= 3 {
		rules.files |= 1 << 14 // truncate
	}
	if abi >= 4 {
		rules.ports, size = 3, unsafe.Sizeof(rules) // bind and connect
	}
	fd, _, e := syscall.Syscall(sysLandlockCreate, uintptr(unsafe.Pointer(&rules)), size, 0)
	if e != 0 {
		return false
	}
	defer syscall.Close(int(fd))
	// Every thread has to be locked in. A build with cgo can't do that and
	// goes without, release builds have no cgo.
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return false
	}
	_, _, e = syscall.AllThreadsSyscall(sysLandlockRestrict, fd, 0, 0)
	return e == 0 && abi >= 4
}
