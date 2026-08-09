// Package cmd holds the small, standalone subcommands that do not belong
// to a specific product package (version, completion). Product commands
// (jira, confluence, bitbucket, auth, api, config, context) are added by
// later tasks.
package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

// Version and Commit are overridden at build time via
// -ldflags "-X github.com/ufelmann/atlassian-cli/internal/cmd.Version=1.2.3
//
//	-X github.com/ufelmann/atlassian-cli/internal/cmd.Commit=abcdef".
//
// Unset builds (go run, go test, a plain go build) report "dev"/"none"
// rather than an empty string, which would print as
// "atl  ()" and look broken.
var (
	Version = "dev"
	Commit  = "none"
)

// NewVersionCommand builds `atl version`.
func NewVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the atl version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmt.Fprintf(cmd.OutOrStdout(), "atl %s (%s)\n", Version, Commit)
			return nil
		},
	}
}
