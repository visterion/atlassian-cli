package cli

import (
	"context"
	"fmt"
	"testing"

	"github.com/ufelmann/atlassian-cli/internal/exitcode"
)

// TestMapErrorContextCanceledIsExitCancel pins spec §3.4: a Ctrl-C (surfaced
// as context.Canceled once signal.NotifyContext fires) must map to exit 2,
// not the generic exit 1 a plain error would receive. Without mapError's
// explicit errors.Is check, exitcode.From's default branch would return
// exitcode.Error here — this test fails if that branch is removed.
func TestMapErrorContextCanceledIsExitCancel(t *testing.T) {
	got := exitcode.From(mapError(context.Canceled))
	if got != exitcode.Cancel {
		t.Fatalf("exitcode.From(mapError(context.Canceled)) = %d, want %d (exitcode.Cancel)", got, exitcode.Cancel)
	}
}

// TestMapErrorWrappedContextCanceledIsExitCancel confirms the check also
// fires when context.Canceled is wrapped, as it would be coming out of
// cobra's ExecuteContext / a command's RunE.
func TestMapErrorWrappedContextCanceledIsExitCancel(t *testing.T) {
	wrapped := fmt.Errorf("running command: %w", context.Canceled)
	got := exitcode.From(mapError(wrapped))
	if got != exitcode.Cancel {
		t.Fatalf("exitcode.From(mapError(wrapped)) = %d, want %d (exitcode.Cancel)", got, exitcode.Cancel)
	}
}

// TestMapErrorPlainErrorIsExitError confirms mapError leaves an ordinary
// error (e.g. cobra's "unknown command" failure) alone, letting
// exitcode.From's default branch classify it as exit 1 (spec §3.4: usage
// errors are 1, not 2). This is the guard the mutation check in the task
// brief calls for: removing mapError's early return would make this and
// the two cancellation tests indistinguishable.
func TestMapErrorPlainErrorIsExitError(t *testing.T) {
	got := exitcode.From(mapError(fmt.Errorf("unknown command %q", "bogus")))
	if got != exitcode.Error {
		t.Fatalf("exitcode.From(mapError(plain)) = %d, want %d (exitcode.Error)", got, exitcode.Error)
	}
}
