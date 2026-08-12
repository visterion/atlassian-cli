//go:build windows

package auth

import (
	"fmt"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// checkPathPermissions is the Windows half of the credential_exec
// permission check (spec §4.3, §4.7, §2.5/§4.2's "owner-only ACL, not mode
// bits" for Windows). It is a deliberate, explicit refusal rather than an
// attempt at Go's POSIX-shaped os.Stat: on Windows, Mode().Perm() for any
// file that is not read-only is synthesized as 0666 regardless of its real
// ACL, so the POSIX check (mode&0022 != 0) is unconditionally true and
// would either refuse every invocation (as it did before this file
// existed, uncaught because the covering tests skipped Windows outright)
// or — had someone "fixed" that by loosening the mask — silently stop
// checking anything at all. Neither is a security verdict; both are a
// coincidence of what Go's Windows stat emulation happens to report.
//
// Real ACL verification (spec §4.2/§7 P3) is not implemented yet. Refusing
// explicitly, with a message that says so, is the honest choice between
// "pretend mode bits mean something they don't" and "silently skip the
// check": credential_exec stays unusable on Windows until the ACL check
// lands, and the failure mode says why instead of misreporting a state
// nothing actually verified.
func checkPathPermissions(path string) error {
	return exitcode.NewError(fmt.Errorf("refusing to run credential_exec: owner-only ACL verification for %s is not implemented on Windows yet (spec §4.2 P3); credential_exec is unavailable on this platform until it is", path))
}
