//go:build !linux

package cmd_test

import (
	"errors"
	"os"
)

// openPTY has no portable implementation here: the ioctls
// pty_linux_test.go uses (TIOCGPTN/TIOCSPTLCK) are Linux-specific.
// TestVersionCommandUsesRedirectedStreamForTTYDetection skips itself when
// this returns an error, so non-Linux platforms simply don't run that
// check rather than failing to build.
func openPTY() (master, slave *os.File, err error) {
	return nil, nil, errors.New("pty allocation is not implemented on this platform")
}
