package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

// NewCompletionCommand builds `atl completion bash|zsh|fish|powershell`,
// generating the script from the live command tree via cmd.Root() so it
// always matches the actual command surface, including everything later
// tasks add.
func NewCompletionCommand() *cobra.Command {
	return &cobra.Command{
		Use:                   "completion [bash|zsh|fish|powershell]",
		Short:                 "Generate the autocompletion script for the specified shell",
		DisableFlagsInUseLine: true,
		ValidArgs:             []string{"bash", "zsh", "fish", "powershell"},
		Args:                  cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			switch args[0] {
			case "bash":
				return cmd.Root().GenBashCompletion(out)
			case "zsh":
				return cmd.Root().GenZshCompletion(out)
			case "fish":
				return cmd.Root().GenFishCompletion(out, true)
			case "powershell":
				return cmd.Root().GenPowerShellCompletionWithDesc(out)
			default:
				// Unreachable: cobra.OnlyValidArgs already restricts args[0]
				// to ValidArgs above.
				return fmt.Errorf("unsupported shell %q", args[0])
			}
		},
	}
}
