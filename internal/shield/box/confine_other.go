//go:build !linux

package box

// confine has nothing to give up here. The box is still a process of its own
// with a time limit.
func confine() bool { return false }
