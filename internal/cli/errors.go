package cli

import (
	"context"
	"errors"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// explicitCoder mirrors exitcode's own unexported "coder" interface so
// errors.As can detect any error type that already knows its own exit
// code (e.g. *api.APIError) without this package importing api or
// exitcode's internal type. Structural — Go interface satisfaction does
// not require a shared declaration.
type explicitCoder interface {
	ExitCode() exitcode.Code
}

// mapError adapts a cobra Execute() error to the classification
// exitcode.From expects (spec §3.4).
//
// Cobra's own argument-parsing failures — unknown command, unknown flag, a
// required flag missing — surface as plain errors, which exitcode.From's
// default branch already maps to exitcode.Error (1). Usage errors are exit
// 1 in this CLI, not 2, so that case needs no wrapping here; wrapping it
// would just be redundant, not wrong, but leaving it alone documents that
// the plain-error path is intentional rather than an oversight.
//
// A context cancellation is the one case that does need translation: Ctrl-C
// (cancelled by Execute's own signal handling, internal/cli/root.go) or a
// command that returns ctx.Err() after a declined prompt produces a
// context.Canceled error, which unwrapped would
// also fall into exitcode.From's default branch and read as exit 1 — a
// plain usage error, indistinguishable from a typo'd flag. Spec §3.4
// reserves exit 2 exclusively for user cancellation, matching gh's
// cmdutil.CancelError, so it is promoted explicitly here.
//
// The explicit-code check runs first and, if it matches, wins outright:
// an error that already carries its own exit code (an *exitcode.Err, or
// any type satisfying ExitCode(), such as api.APIError) must not be
// demoted to Cancel just because context.Canceled also happens to be
// present somewhere in its chain. That is not a hypothetical — an HTTP
// call made with a context that gets cancelled mid-flight surfaces as a
// *url.Error wrapping context.Canceled regardless of the response status
// that already arrived, so a 401 hitting the wire the instant the user
// hits Ctrl-C would otherwise report exit 2 and silently defeat a script's
// `if [ $? -eq 4 ]; then atl login; fi` (review round 1, I-3).
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if hasExplicitExitCode(err) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return exitcode.NewCancel(err)
	}
	return err
}

// hasExplicitExitCode reports whether err (or anything it wraps) already
// carries its own exit code, either as an *exitcode.Err or as any type
// implementing explicitCoder.
func hasExplicitExitCode(err error) bool {
	var e *exitcode.Err
	if errors.As(err, &e) {
		return true
	}
	var c explicitCoder
	return errors.As(err, &c)
}
