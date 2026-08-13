//go:build !windows

package ownerfile

// LockDown is a no-op on POSIX platforms: the 0600 mode the caller already
// applied via Chmod before renaming the file into place is what makes it
// owner-only there.
func LockDown(path string) error { return nil }
