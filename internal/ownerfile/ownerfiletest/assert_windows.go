//go:build windows

package ownerfiletest

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AssertOwnerOnly fails the test unless path carries the owner-only DACL
// that ownerfile.LockDown installs: a *protected* DACL (one that no longer
// inherits entries from the containing directory) whose every entry grants
// access to the current user and to nobody else.
//
// The mode-bit assertion the POSIX build makes is meaningless here: Go's
// os.Stat on Windows reports 0666 for any file that is not marked
// read-only, whatever its ACL says, so `Perm() == 0600` can only ever fail
// on Windows — never pass, and never mean anything. Asserting the DACL is
// the same security property (spec §4.2, §4.4: "0600 bzw. Owner-only-ACL")
// stated in the terms the platform actually enforces.
//
// Both halves matter. Without the protected-DACL check, a file that kept
// its inherited ACEs — including whatever group the parent directory
// grants — still passes on the strength of the one explicit ACE. Without
// the per-ACE SID check, a DACL that is protected but grants Everyone
// passes too.
func AssertOwnerOnly(tb testing.TB, path string) {
	tb.Helper()

	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		tb.Fatalf("reading security descriptor of %s: %v", path, err)
	}

	control, _, err := sd.Control()
	if err != nil {
		tb.Fatalf("reading security descriptor control bits of %s: %v", path, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		tb.Fatalf("%s has an unprotected DACL: it still inherits entries from its parent directory, so anything that directory grants reaches this file", path)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		tb.Fatalf("reading DACL of %s: %v", path, err)
	}
	if dacl == nil {
		tb.Fatalf("%s has a NULL DACL, which grants full control to everyone", path)
	}
	if dacl.AceCount != 1 {
		tb.Fatalf("%s has %d DACL entries, want exactly 1 (the current user)", path, dacl.AceCount)
	}

	token := windows.GetCurrentProcessToken()
	me, err := token.GetTokenUser()
	if err != nil {
		tb.Fatalf("looking up the current user: %v", err)
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			tb.Fatalf("reading DACL entry %d of %s: %v", i, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			tb.Fatalf("DACL entry %d of %s has ACE type %d, want an access-allowed entry", i, path, ace.Header.AceType)
		}
		// The SID is stored inline after the fixed part of the ACE, with
		// SidStart as its first dword — the documented layout of
		// ACCESS_ALLOWED_ACE. This is a pointer-to-pointer conversion of a
		// field address, not uintptr arithmetic.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(me.User.Sid) {
			tb.Fatalf("DACL entry %d of %s grants %s (access mask %#x); only the current user (%s) may appear",
				i, path, sid, uint32(ace.Mask), me.User.Sid)
		}
	}
}
