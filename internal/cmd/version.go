// Package cmd holds the small, standalone subcommands that do not belong
// to a specific product package (version, completion). Product commands
// (jira, confluence, bitbucket, auth, api, config, context) are added by
// later tasks.
package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/render"
)

// Version and Commit are overridden at build time via
// -ldflags "-X github.com/visterion/atlassian-cli/internal/cmd.Version=1.2.3
//
//	-X github.com/visterion/atlassian-cli/internal/cmd.Commit=abcdef".
//
// Unset builds (go run, go test, a plain go build) report "dev"/"none"
// rather than an empty string, which would print as
// "atl  ()" and look broken.
var (
	Version = "dev"
	Commit  = "none"
)

// NewVersionCommand builds `atl version`. It is deliberately the seam that
// proves the render layer end to end (review round 1, C-4): the output
// contract (spec §3.3) applies to every command, not just atl api, so
// `atl version` honours the global --json flag and stdout's real TTY-ness
// via render.DetectOptions, exactly like a real product command would.
func NewVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the atl version",
		Long: `Print atl's version and the commit it was built from.

Both are stamped in at build time; a build that was not stamped reports
"dev"/"none" and says so on stderr. Like every other command it honours
--json, so a script can read the version without parsing prose.`,
		Example: `  atl version
  atl version --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			jsonFlag, err := cmd.Flags().GetBool("json")
			if err != nil {
				// The --json flag is registered as a persistent flag on the
				// root command (internal/cli.NewRoot); its absence here would
				// be a wiring bug in this build, not a user-facing condition.
				return fmt.Errorf("reading --json flag: %w", err)
			}
			out := cmd.OutOrStdout()
			opts := render.DetectOptions(render.AsFile(out), render.AsFile(cmd.ErrOrStderr()), jsonFlag, "", "")

			if Version == "dev" {
				// A real diagnostic, not a test fixture: any build that was
				// not stamped via -ldflags reports "dev", and a user seeing
				// that in the version output benefits from knowing why. It
				// also happens to double as the "warning on stderr while
				// stdout stays parseable" case spec §7 P1 #60 requires
				// covered — deterministically, since go test/go run/a plain
				// go build never set Version.
				render.Warn("atl: this build was not stamped with -ldflags -X; reporting version %q", Version)
			}

			if opts.UseJSON() {
				return render.JSON(out, map[string]string{
					"version": Version,
					"commit":  Commit,
				}, opts)
			}
			fmt.Fprintf(out, "atl %s (%s)\n", Version, Commit)
			return nil
		},
	}
}
