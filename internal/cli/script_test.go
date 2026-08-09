package cli_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/rogpeppe/go-internal/testscript"
	"github.com/ufelmann/atlassian-cli/internal/cli"
	"github.com/ufelmann/atlassian-cli/internal/exitcode"
	"github.com/ufelmann/atlassian-cli/internal/transport"
)

// TestMain registers "atl" as an in-process command for the testscript
// engine: `exec atl ...` in a .txtar script re-execs this test binary,
// which then runs atlMain instead of the normal test harness. This is the
// CLI-level test harness later tasks build their assertions about stdout,
// stderr and exit codes on top of.
func TestMain(m *testing.M) {
	os.Exit(testscript.RunMain(m, map[string]func() int{
		"atl": atlMain,
	}))
}

// atlMain mirrors cmd/atl/main.go's run/exit-code logic exactly, so the
// script harness observes the same behaviour a real install of the binary
// would (in particular the same exit-code mapping via exitcode.From).
func atlMain() int {
	err := cli.Execute(cli.NewRoot())
	if err != nil {
		fmt.Fprintln(os.Stderr, "atl:", transport.Redact(err.Error()))
		return int(exitcode.From(err))
	}
	return 0
}

func TestScripts(t *testing.T) {
	testscript.Run(t, testscript.Params{
		Dir: "testdata/script",
	})
}
