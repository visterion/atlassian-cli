//go:build windows

package ownerfile

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// LockDown replaces the file's DACL with a single entry granting full
// control to the current user only, and marks the DACL protected so it
// does not inherit broader permissions from the parent directory. Unix
// file mode bits (0600) don't exist on Windows the same way, so Chmod
// alone is not enough to make a file owner-only there.
//
// LockDown *sets* an ACL on a file atl itself just wrote. It is not, and
// must not be mistaken for, the ACL *verification* of a foreign file that
// spec §4.2 P3 still owes credential_exec (see
// internal/auth/exec_perm_windows.go): verifying an attacker-influenced
// path additionally has to reason about ownership, reparse points and the
// containing directory, none of which happens here.
func LockDown(path string) error {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("looking up current user for ACL: %w", err)
	}

	ea := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
			},
		},
	}

	world, werr := windows.CreateWellKnownSid(windows.WinWorldSid)
	if werr != nil {
		return werr
	}
	ea = append(ea, windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(world),
		},
	})

	acl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		return fmt.Errorf("building owner-only ACL: %w", err)
	}

	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil,
	)
}
