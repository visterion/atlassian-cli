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
		Use:   "completion [bash|zsh|fish|powershell]",
		Short: "Generate the autocompletion script for the specified shell",
		Long: `Print a shell completion script on stdout. The script is generated from the
live command tree, so it always matches the commands and flags this binary
actually has.

Load it in the current shell, or install it where the shell looks for
completions:

  bash        source <(atl completion bash)
  zsh         atl completion zsh > "${fpath[1]}/_atl"
  fish        atl completion fish | source
  powershell  atl completion powershell | Out-String | Invoke-Expression

Exactly one shell name is required, and only these four are accepted.`,
		Example: `  atl completion bash
  atl completion zsh`,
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
