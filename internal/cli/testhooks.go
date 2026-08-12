package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/critical"
)

// testHooksEnabled reports whether ATL_TEST_HOOKS is set, gating the
// hidden commands below from registration in NewRoot. Nobody sets this by
// accident, so they are unreachable in a normal build or a normal
// invocation of the shipped binary.
func testHooksEnabled() bool {
	return os.Getenv("ATL_TEST_HOOKS") != ""
}

// announceReady writes a fixed marker line to stderr the instant a hook
// command starts running, so the test harness (script_test.go) can wait
// for it instead of sleeping a fixed duration before sending a signal —
// under a loaded or parallel test run, a fixed sleep can fire before the
// child has actually installed its signal channel, in which case the
// signal would hit Go's default disposition and the child would die with
// the wrong exit code rather than the one being tested for (review round
// 2, N-3). By the time this line is observed, Execute has already called
// signal.Notify (it does so before cobra ever dispatches to a RunE), so
// there is no corresponding readiness gap on the signal-handling side.
func announceReady() {
	fmt.Fprintln(os.Stderr, "ready")
}

// newBlockUntilCanceledCommand builds a hidden command that blocks until
// its context is cancelled and then returns ctx.Err(). It exists solely so
// the CLI-level test harness (script_test.go's blockandsignal) can send a
// real SIGINT to a real subprocess and assert the resulting exit code,
// proving Execute's signal-to-exit-code plumbing (spec §3.4) end to end
// rather than only at the mapError unit-test level. This is the
// cooperative case: the command does consult ctx.Done() and unwinds on
// the first signal.
func newBlockUntilCanceledCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "__block-until-canceled",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			announceReady()
			<-cmd.Context().Done()
			return cmd.Context().Err()
		},
	}
}

// newCriticalWindowCommand builds a hidden command that spends its whole
// life inside critical.Do, the window internal/auth's refresh-token
// rotation runs in (spec §4.6). It exists so the deferral can be proven
// against a *real* signal delivered to a *real* process: the unit tests in
// internal/critical call Interrupt directly, which says nothing about
// whether Execute's signal handler actually routes through it.
//
// The sequence it makes observable: "ready" → (signal arrives) → the
// deferral notice from Execute's handler → "persisted", written from
// inside the still-open window → exit 2 from the cancellation that was
// held back. A regression that cancels immediately loses the ordering,
// and one that drops the deferred cancel loses the exit code.
func newCriticalWindowCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "__critical-window",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			err := critical.Do(func() error {
				announceReady()
				// Wait for the signal to have been deferred rather than
				// sleeping a fixed span. The loop also breaks on an
				// already-cancelled context, which is the regression case:
				// waiting only on Pending() there would burn the harness's
				// whole timeout and report "never closed stderr" instead
				// of the actual fault.
				deadline := time.Now().Add(5 * time.Second)
				for critical.Pending() == 0 && cmd.Context().Err() == nil && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
				}
				// Long enough that a second signal — which must kill the
				// process outright, deferral or not — reliably wins the
				// race against the lines below.
				time.Sleep(750 * time.Millisecond)
				// The assertion that actually distinguishes a deferral
				// from a plain cancellation: with the deferral removed,
				// the notice and "persisted" still appear in the same
				// order (the notice is printed by the signal handler
				// either way), so only the context's own state inside the
				// window tells the two builds apart.
				if cmd.Context().Err() != nil {
					fmt.Fprintln(os.Stderr, "cancelled-inside-window")
				}
				fmt.Fprintln(os.Stderr, "persisted")
				return nil
			})
			if err != nil {
				return err
			}
			// The deferred cancellation is applied as critical.Do returns,
			// so by now the context is cancelled and this reports it the
			// same way any interruptible command would.
			return cmd.Context().Err()
		},
	}
}

// newIgnoreCancelCommand builds a hidden command that deliberately never
// consults its context at all. It exists to prove the *second*-signal
// escalation in Execute (escalateOnSignal) actually fires and force-exits
// with exitcode.Cancel — without it, a command like this one would be
// completely unkillable, which was the exact, verified failure mode
// review round 1's C-3 fix addressed, and review round 2's N-1 pointed out
// had no covering test of its own: deleting escalateOnSignal's second-
// signal branch left the suite green because __block-until-canceled alone
// can only ever exercise the first-signal path.
func newIgnoreCancelCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "__ignore-cancel",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			announceReady()
			select {} // deliberately never returns on its own
		},
	}
}
