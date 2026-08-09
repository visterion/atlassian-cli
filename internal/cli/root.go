// Package cli assembles the cobra command tree and is the place where
// Task 5's error classification (internal/api.APIError.ExitCode via
// internal/exitcode) finally reaches the process boundary: NewRoot builds
// the tree, Execute runs it under a cancellable context and maps the
// result onto atl's exit codes (spec §3.4).
package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/ufelmann/atlassian-cli/internal/cmd"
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

	return root
}

// Execute runs root under a context that is cancelled on SIGINT/SIGTERM,
// so a command that checks ctx.Err() (or an HTTP call made with it) sees
// the cancellation, and maps the result onto atl's exit codes: a
// cancellation becomes exitcode.Cancel (2, spec §3.4), matching gh's
// Ctrl-C behaviour; everything else is returned unchanged for
// exitcode.From's own classification (including Task 5's
// api.APIError.ExitCode, reached via errors.As).
func Execute(root *cobra.Command) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return mapError(root.ExecuteContext(ctx))
}
