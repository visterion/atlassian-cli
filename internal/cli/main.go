package cli

import (
	"fmt"
	"os"

	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// Main builds and runs the root command, prints a redacted error to
// stderr, and returns the process exit code atl should use. It is the
// single implementation of that logic: cmd/atl/main.go calls it for the
// real binary, and the testscript harness (internal/cli/script_test.go)
// calls the exact same function for the in-process "atl" command it
// registers. Before this, the harness re-implemented main.go's
// redact-and-exit-code logic inline, so a change to the real main.go (e.g.
// dropping transport.Redact, or mishandling exitcode.From) could leave
// every txtar script green — Main exists so that drift is structurally
// impossible.
func Main() int {
	err := Execute(NewRoot())
	if err == nil {
		return 0
	}
	// Redaction applies to the final error path too: a token must never
	// reach stderr, not even through a wrapped error (spec §4.5).
	fmt.Fprintln(os.Stderr, "atl:", transport.Redact(err.Error()))
	return int(exitcode.From(err))
}
