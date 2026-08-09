package main

import (
	"fmt"
	"os"

	"github.com/ufelmann/atlassian-cli/internal/cli"
	"github.com/ufelmann/atlassian-cli/internal/exitcode"
	"github.com/ufelmann/atlassian-cli/internal/transport"
)

func main() {
	if err := run(); err != nil {
		// Redaction applies to the final error path too: a token must never
		// reach stderr, not even through a wrapped error (spec §4.5).
		fmt.Fprintln(os.Stderr, "atl:", transport.Redact(err.Error()))
		os.Exit(int(exitcode.From(err)))
	}
}

func run() error {
	return cli.Execute(cli.NewRoot())
}
