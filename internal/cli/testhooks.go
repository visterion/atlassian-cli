package cli

import (
	"os"

	"github.com/spf13/cobra"
)

// testHooksEnabled reports whether ATL_TEST_HOOKS is set, gating
// newBlockUntilCanceledCommand's registration in NewRoot. Nobody sets this
// by accident, so the hidden command is unreachable in a normal build or a
// normal invocation of the shipped binary.
func testHooksEnabled() bool {
	return os.Getenv("ATL_TEST_HOOKS") != ""
}

// newBlockUntilCanceledCommand builds a hidden command that blocks until
// its context is cancelled and then returns ctx.Err(). It exists solely so
// the CLI-level test harness (script_test.go's blockandsignal) can send a
// real SIGINT to a real subprocess and assert the resulting exit code,
// proving Execute's signal-to-exit-code plumbing (spec §3.4) end to end
// rather than only at the mapError unit-test level.
func newBlockUntilCanceledCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "__block-until-canceled",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			<-cmd.Context().Done()
			return cmd.Context().Err()
		},
	}
}
