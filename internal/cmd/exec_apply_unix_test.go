//go:build !windows

package cmd

import (
	"net/http"
	"testing"
)

// assertExecSourcedAuthorization checks the outcome of applying a
// credential_exec-sourced authenticator to req. On POSIX the configured
// command runs, so the Authorization header it produced is what gets
// asserted. See the Windows build of this file for why the assertion has
// to differ there at all.
func assertExecSourcedAuthorization(t *testing.T, req *http.Request, applyErr error, want string) {
	t.Helper()
	if applyErr != nil {
		t.Fatalf("Apply: %v", applyErr)
	}
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
}
