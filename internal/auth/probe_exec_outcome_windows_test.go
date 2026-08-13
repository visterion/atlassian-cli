//go:build windows

package auth

import (
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// assertExecSourcedProbeOutcome is the Windows half of
// TestProbeAcceptsExecSourcedAPIToken.
//
// credential_exec does not run on Windows at all: owner-only ACL
// verification of config.yml is not implemented yet, and checking POSIX
// mode bits instead would be theatre, because Go's os.Stat there reports
// 0666 for every file that is not read-only whatever its ACL says. atl
// therefore refuses, loudly and by name (spec §4.2 P3,
// exec_perm_windows.go). That refusal is a security property, so this is
// an assertion rather than a t.Skip: if someone deletes the refusal, or
// "fixes" it into a silent pass, this test says so on the platform where
// it matters.
//
// The distinction the assertion draws is the one the test as a whole is
// about: the probe must have failed because credential_exec cannot run
// here, not because the probe rejected the credential for having an "exec"
// source. The second is the regression the test was written for, and it
// would otherwise hide behind the first.
func assertExecSourcedProbeOutcome(t *testing.T, kind product.CredentialKind, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("Probe succeeded with a credential_exec credential (kind %q); credential_exec must be refused on Windows until ACL verification exists", kind)
	}
	msg := err.Error()
	if strings.Contains(msg, "probe only applies") {
		t.Fatalf("Probe rejected the credential for its exec *source* rather than running it: %v", msg)
	}
	if !strings.Contains(msg, "credential_exec") || !strings.Contains(msg, "ACL") || !strings.Contains(msg, "Windows") {
		t.Fatalf("want the documented credential_exec/ACL/Windows refusal, got %q", msg)
	}
	// exitcode.Error, not exitcode.Auth: an unimplemented platform check is
	// atl refusing to act, not the credential being rejected by Atlassian —
	// a script keying on exit 4 must not be told to re-run `atl login`.
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (a refusal, not an auth failure)", got, exitcode.Error)
	}
}
