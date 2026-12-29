//go:build !unix

package safecopy

// diskFree is not known on this system, so only the size limit applies.
func diskFree(string) (uint64, bool) { return 0, false }
