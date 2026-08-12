// Command atl is the entry point. All behaviour lives in internal/cli;
// main.go is intentionally a thin wrapper so the testscript harness
// (internal/cli/script_test.go) can call the exact same cli.Main used
// here, rather than a reimplementation that could drift from it.
package main

import (
	"os"

	"github.com/visterion/atlassian-cli/internal/cli"
)

func main() {
	os.Exit(cli.Main())
}
