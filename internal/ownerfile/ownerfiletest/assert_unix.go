//go:build !windows

// Package ownerfiletest provides the platform-appropriate assertion for
// "atl restricted this file to its owner" (spec §4.2 for config.yml, §4.4
// for the credential file).
//
// It exists as its own package rather than as a helper inside each test
// file because the property being asserted is a different property on each
// platform, and a test that only knows about one of them is the failure
// this whole package is a reaction to: internal/auth/store and
// internal/config both asserted `Mode().Perm() == 0600`, which on Windows
// compares against a number Go synthesizes from the read-only attribute
// and never consults the ACL at all. Three test files asserting the wrong
// thing is three chances to "fix" it by skipping Windows.
//
// This is a test assertion about a file atl itself just wrote. It is
// deliberately not a general-purpose security verdict about a foreign path
// — see internal/ownerfile.LockDown's doc comment and
// internal/auth/exec_perm_windows.go.
package ownerfiletest

import (
	"os"
	"testing"
)

// AssertOwnerOnly fails the test unless path is readable and writable by
// its owner alone: mode 0600 on POSIX.
func AssertOwnerOnly(tb testing.TB, path string) {
	tb.Helper()
	st, err := os.Stat(path)
	if err != nil {
		tb.Fatalf("stat %s: %v", path, err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		tb.Fatalf("permissions of %s = %o, want 0600", path, perm)
	}
}
