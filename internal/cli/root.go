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
	"github.com/ufelmann/atlassian-cli/internal/cmd"
	"github.com/ufelmann/atlassian-cli/internal/exitcode"
)

// NewRoot builds the `atl` root command with its global flags and the
// subcommands this task owns (version, completion). Later tasks add auth,
// api, config, context, jira, confluence and bitbucket via root.AddCommand.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:   "atl",
		Short: "atl is a unified CLI for Jira, Confluence and Bitbucket Cloud",
		Long: "atl is a unified CLI for Jira, Confluence and Bitbucket Cloud,\n" +
			"modelled on GitHub's gh.",
		// Errors and usage text are printed by our own error mapping in
		// main, not by cobra: SilenceErrors keeps cobra from writing
		// "Error: ..." to stderr itself (main does that, after passing the
		// error through transport.Redact), and SilenceUsage keeps a failed
		// command from dumping the full usage block on every error, which
		// gh also avoids.
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().String("context", "", "context to use (defaults to the current context)")
	root.PersistentFlags().Bool("json", false, "force JSON output even at a terminal")

	root.AddCommand(cmd.NewVersionCommand())
	root.AddCommand(cmd.NewCompletionCommand())

	if testHooksEnabled() {
		root.AddCommand(newBlockUntilCanceledCommand())
	}

	return root
}

// Execute runs root under a context that is cancelled on SIGINT/SIGTERM,
// so a command that checks ctx.Err() (or an HTTP call made with it) sees
// the cancellation, and maps the result onto atl's exit codes: a
// cancellation becomes exitcode.Cancel (2, spec §3.4), matching gh's
// Ctrl-C behaviour; everything else is returned unchanged for
// exitcode.From's own classification (including Task 5's
// api.APIError.ExitCode, reached via errors.As).
//
// signal.NotifyContext only cancels ctx on the *first* signal it sees;
// after that it keeps absorbing further SIGINT/SIGTERM into its internal
// channel forever rather than letting Go's default terminate-on-SIGINT
// behaviour resume. A command that never consults ctx.Done() (or one
// stuck somewhere that doesn't check it promptly) would then be
// unkillable — Ctrl-C twice would do nothing. The goroutine below re-arms
// a plain signal.Notify for exactly that follow-up signal, once the first
// one has already cancelled ctx, and force-exits with exitcode.Cancel —
// the same second-Ctrl-C escape hatch most CLIs (including gh, via
// Go's runtime default before any handler is installed) provide.
func Execute(root *cobra.Command) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	done := make(chan struct{})
	defer close(done)
	go escalateOnSecondSignal(ctx, done)

	return mapError(root.ExecuteContext(ctx))
}

// escalateOnSecondSignal waits for ctx (already wired to the first
// SIGINT/SIGTERM by Execute) to be cancelled, then listens for one more
// signal until either it arrives (force-exit) or done closes because
// Execute's command has already returned on its own.
func escalateOnSecondSignal(ctx context.Context, done <-chan struct{}) {
	select {
	case <-ctx.Done():
	case <-done:
		return
	}

	second := make(chan os.Signal, 1)
	signal.Notify(second, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(second)

	select {
	case <-second:
		fmt.Fprintln(os.Stderr, "atl: second interrupt, exiting immediately")
		os.Exit(int(exitcode.Cancel))
	case <-done:
	}
}
