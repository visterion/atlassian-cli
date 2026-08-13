//go:build !windows

package auth

import (
	"testing"

	"github.com/visterion/atlassian-cli/internal/product"
)

// assertExecSourcedProbeOutcome is the POSIX half of
// TestProbeAcceptsExecSourcedAPIToken: credential_exec works here, so the
// probe runs to completion and classifies the credential.
func assertExecSourcedProbeOutcome(t *testing.T, kind product.CredentialKind, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("Probe rejected an exec-sourced api-token credential: %v", err)
	}
	if kind != product.KindClassicToken {
		t.Fatalf("kind = %q, want classic-token (the site candidate answered 200 first)", kind)
	}
}
