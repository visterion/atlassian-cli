// Package cli assembles the cobra command tree and is the place where
// Task 5's error classification (internal/api.APIError.ExitCode via
// internal/exitcode) finally reaches the process boundary: NewRoot builds
// the tree, Execute runs it under a cancellable context and maps the
// result onto atl's exit codes (spec §3.4).
package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/cmd"
	"github.com/visterion/atlassian-cli/internal/critical"
	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// NewRoot builds the `atl` root command with its global flags and the
// subcommands that exist so far (api, version, completion). Later tasks add
// auth, config, context, jira, confluence and bitbucket via root.AddCommand.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		// The help text itself lives in internal/cmd (root_help.go), with
		// the rest of atl's help and within reach of the test that runs
		// every example in the tree.
		Use:     "atl",
		Short:   cmd.RootShort,
		Long:    cmd.RootLong,
		Example: cmd.RootExample,
		// Errors and usage text are printed by our own error mapping in
		// main, not by cobra: SilenceErrors keeps cobra from writing
		// "Error: ..." to stderr itself (main does that, after passing the
		// error through transport.Redact), and SilenceUsage keeps a failed
		// command from dumping the full usage block on every error, which
		// gh also avoids.
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	// The credential-store flags are global, not login-only: every command
	// that reaches a credential needs to be able to say which store it
	// lives in (spec §3.1's flag table). --context and --json are global for
	// the same reason. All of them, and their help text, come from
	// internal/cmd so the help lives in one place.
	cmd.RegisterGlobalFlags(root.PersistentFlags())

	root.AddCommand(cmd.NewAPICommand())
	root.AddCommand(cmd.NewVersionCommand())
	root.AddCommand(cmd.NewCompletionCommand())
	root.AddCommand(cmd.NewAuthCommand())
	root.AddCommand(cmd.NewConfigCommand())
	root.AddCommand(cmd.NewContextCommand())
	root.AddCommand(cmd.NewJiraCommand())
	root.AddCommand(cmd.NewConfluenceCommand())
	root.AddCommand(cmd.NewBitbucketCommand())

	// Top-level aliases for the three auth verbs people type most (spec
	// §3.1). They are separately constructed commands, not the same
	// *cobra.Command added twice: cobra stores a parent pointer on each
	// command, so sharing one instance would make `atl auth login --help`
	// and `atl login --help` fight over it.
	root.AddCommand(cmd.NewLoginCommand())
	root.AddCommand(cmd.NewLogoutCommand())
	root.AddCommand(cmd.NewWhoamiCommand())

	if testHooksEnabled() {
		root.AddCommand(newBlockUntilCanceledCommand())
		root.AddCommand(newIgnoreCancelCommand())
		root.AddCommand(newCriticalWindowCommand())
	}

	return root
}

// Execute runs root under a context that is cancelled by the first
// SIGINT/SIGTERM it receives, so a command that checks ctx.Done() (or an
// HTTP call made with it) sees the cancellation, and maps the result onto
// atl's exit codes: a cancellation becomes exitcode.Cancel (2, spec §3.4),
// matching gh's Ctrl-C behaviour; everything else is returned unchanged
// for exitcode.From's own classification (including Task 5's
// api.APIError.ExitCode, reached via errors.As).
//
// Deliberately not signal.NotifyContext (used in an earlier revision):
// NotifyContext hands back only a context, with its own internal signal
// channel this package cannot observe. A second signal.Notify registered
// afterwards, once ctx.Done() has already fired, to catch a follow-up
// signal has an unavoidable window between the cancellation becoming
// observable and that second registration completing, during which a
// signal is delivered only to NotifyContext's own channel and is silently
// dropped (review round 2, N-2) — leaving the user needing a third Ctrl-C
// rather than a second. Here there is exactly one channel, registered
// before anything else runs, and this function itself — not two separate,
// separately-registered listeners — decides what the first signal means
// (cancel ctx) versus every signal after that (force-quit): no second
// registration, so no window.
func Execute(root *cobra.Command) error {
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	defer close(done)
	go escalateOnSignal(sig, cancel, done)

	return mapError(root.ExecuteContext(ctx))
}

// escalateOnSignal cancels ctx (via cancel) on the first signal it
// receives from sig, so a command consulting ctx.Done() unwinds promptly
// (mapError then turns that into exitcode.Cancel) — unless a credential
// write is in flight, in which case critical.Interrupt holds the
// cancellation back until that write has completed and says so on stderr
// (spec §4.6). Every signal after the
// first is treated as the user having given up waiting for a graceful
// exit — most CLIs' "hit Ctrl-C twice to force quit" escape hatch — and
// force-exits immediately with exitcode.Cancel, which matters for a
// command that never consults ctx.Done() at all (or is stuck somewhere
// that doesn't check it promptly): without this, such a command would be
// completely unkillable, which was the actual, verified bug this whole
// mechanism exists to fix (review round 1, C-3). Returns once done closes,
// i.e. once Execute's command has already finished on its own.
func escalateOnSignal(sig <-chan os.Signal, cancel context.CancelFunc, done <-chan struct{}) {
	first := true
	for {
		select {
		case <-sig:
			if first {
				first = false
				// Deferred rather than applied when a rotation is
				// mid-flight: cancelling between the token exchange and
				// the write-back destroys the only valid refresh token
				// (spec §4.6). The escalation below is unaffected — a
				// second signal still exits at once, deferral or not.
				critical.Interrupt(cancel, os.Stderr)
				continue
			}
			fmt.Fprintln(os.Stderr, "atl: second interrupt, exiting immediately")
			os.Exit(int(exitcode.Cancel))
		case <-done:
			return
		}
	}
}
