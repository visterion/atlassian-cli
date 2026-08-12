//go:build windows

package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// TestWindowsPermissionCheckIsExplicit is C-2's regression test. It cannot
// run in this repository's Linux CI (a windows-tagged file only builds
// under GOOS=windows), but it type-checks there via `go vet
// -tags=windows`/cross-compilation and runs on any Windows CI configured
// for this project.
//
// Before checkPathPermissions moved to exec_perm_windows.go,
// checkConfigPermissions tested Mode().Perm()&0o022 unconditionally.
// Go's os.Stat on Windows synthesizes 0666 for any file that is not
// read-only regardless of its real ACL, so that condition was always true
// and credential_exec always refused to run — a coincidence of Go's
// Windows stat emulation masquerading as a security verdict, not an actual
// check of anything. This test pins the corrected behaviour: an explicit,
// clearly-labelled refusal (owner-only ACL verification is not
// implemented on Windows yet), not a silent pass and not a mode-bit guess.
func TestWindowsPermissionCheckIsExplicit(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := checkPathPermissions(cfgPath)
	if err == nil {
		t.Fatal("checkPathPermissions succeeded on Windows, want an explicit refusal until ACL verification is implemented")
	}
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (Error, a refusal not an auth failure)", exitcode.From(err), exitcode.Error)
	}
	if got := err.Error(); !strings.Contains(got, "ACL") || !strings.Contains(got, "Windows") {
		t.Fatalf("message must name the real limitation (ACL verification, Windows), got %q", got)
	}
}
