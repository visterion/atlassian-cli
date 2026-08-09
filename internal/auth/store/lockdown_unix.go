//go:build !windows

package store

// lockDownFile is a no-op on POSIX platforms: the 0600 mode already applied
// via Chmod in persistLocked is sufficient to make the file owner-only.
func lockDownFile(path string) error { return nil }
