package cli

import (
	"context"
	"fmt"
	"testing"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// TestMapErrorContextCanceledIsExitCancel pins spec §3.4: a Ctrl-C (surfaced
// as context.Canceled once Execute's signal handling cancels ctx) must map
// to exit 2, not the generic exit 1 a plain error would receive. Without mapError's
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

// fakeAuthError satisfies explicitCoder the same way api.APIError does
// (via ExitCode() exitcode.Code), without this test depending on the api
// package. It stands in for the case review round 1 flagged (I-3): an
// error that already knows it is an auth failure but also wraps
// context.Canceled because the HTTP call it came from was aborted by the
// same cancellation that produced the Ctrl-C.
type fakeAuthError struct{ wrapped error }

func (e *fakeAuthError) Error() string           { return "auth failed: " + e.wrapped.Error() }
func (e *fakeAuthError) Unwrap() error           { return e.wrapped }
func (e *fakeAuthError) ExitCode() exitcode.Code { return exitcode.Auth }

// TestMapErrorExplicitCoderWinsOverContextCanceled pins I-3: an error that
// already carries its own exit code (here Auth, 4) must not be demoted to
// Cancel (2) just because context.Canceled also appears in its chain —
// e.g. a 401 whose underlying HTTP call was aborted by the same Ctrl-C
// that the user just sent. Without the hasExplicitExitCode guard running
// first, mapError's errors.Is(err, context.Canceled) branch would win and
// a script's `if [ $? -eq 4 ]` would never fire.
func TestMapErrorExplicitCoderWinsOverContextCanceled(t *testing.T) {
	err := &fakeAuthError{wrapped: fmt.Errorf("request: %w", context.Canceled)}
	got := exitcode.From(mapError(err))
	if got != exitcode.Auth {
		t.Fatalf("exitcode.From(mapError(authErrWrappingCanceled)) = %d, want %d (exitcode.Auth)", got, exitcode.Auth)
	}
}

// TestMapErrorExitCodeErrWinsOverContextCanceled is the same guard for the
// *exitcode.Err path specifically (as opposed to a bare ExitCode()
// implementor), since hasExplicitExitCode checks both.
func TestMapErrorExitCodeErrWinsOverContextCanceled(t *testing.T) {
	err := exitcode.NewAuth(fmt.Errorf("request: %w", context.Canceled))
	got := exitcode.From(mapError(err))
	if got != exitcode.Auth {
		t.Fatalf("exitcode.From(mapError(exitcodeErrWrappingCanceled)) = %d, want %d (exitcode.Auth)", got, exitcode.Auth)
	}
}
