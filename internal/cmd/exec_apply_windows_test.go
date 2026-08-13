//go:build windows

package cmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// assertExecSourcedAuthorization checks the outcome of applying a
// credential_exec-sourced authenticator to req.
//
// On Windows the configured command never runs: atl refuses
// credential_exec outright until the owner-only ACL verification of spec
// §4.2 P3 exists, because Go's os.Stat there reports 0666 for any file
// that is not read-only whatever its ACL says, and checking that number
// would be theatre rather than a control
// (internal/auth/exec_perm_windows.go). So the header the POSIX build
// asserts cannot exist here, and want is deliberately unused.
//
// The refusal is asserted rather than skipped: it is a security property,
// and a t.Skip here would leave the platform CI leg green if someone
// deleted the refusal or turned it into a silent pass. Everything each
// caller is really about — that authenticatorFor/resolveTarget wire
// credential_exec into an authenticator at all, with the right Kind(), and
// that the probe sees it — is asserted identically on both platforms; only
// this last step differs.
func assertExecSourcedAuthorization(t *testing.T, req *http.Request, applyErr error, want string) {
	t.Helper()
	if applyErr == nil {
		t.Fatalf("Apply succeeded and set Authorization %q; credential_exec must be refused on Windows until ACL verification exists (it would have wanted %q)",
			req.Header.Get("Authorization"), want)
	}
	msg := applyErr.Error()
	if !strings.Contains(msg, "credential_exec") || !strings.Contains(msg, "ACL") || !strings.Contains(msg, "Windows") {
		t.Fatalf("want the documented credential_exec/ACL/Windows refusal, got %q", msg)
	}
	if got := exitcode.From(applyErr); got != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (a refusal, not an auth failure)", got, exitcode.Error)
	}
	// A refused Apply must leave the request untouched. Setting a header
	// and then reporting an error would mean a caller that logs and
	// continues still sends something.
	if got := req.Header.Get("Authorization"); got != "" {
		t.Fatalf("Apply refused but still set Authorization to %q", got)
	}
}
