package cli

import (
	"context"
	"errors"

	"github.com/ufelmann/atlassian-cli/internal/exitcode"
)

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
// (via signal.NotifyContext) or a command that returns ctx.Err() after a
// declined prompt produces a context.Canceled error, which unwrapped would
// also fall into exitcode.From's default branch and read as exit 1 — a
// plain usage error, indistinguishable from a typo'd flag. Spec §3.4
// reserves exit 2 exclusively for user cancellation, matching gh's
// cmdutil.CancelError, so it is promoted explicitly here.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return exitcode.NewCancel(err)
	}
	return err
}
