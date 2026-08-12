package cli_test

// TestNewRootRegistersConvenienceCommands guards C-1 from Task 11's
// review round 1: internal/cmd's own tests build a synthetic cobra root
// via newJiraCommand(resolve) etc, which never proves the real
// cli.NewRoot() actually wires those trees in. Deleting
// root.AddCommand(cmd.NewJiraCommand()) at internal/cli/root.go left the
// full `go test ./...` suite green before this test (and
// testdata/script/convenience.txtar) existed — this asserts against
// cli.NewRoot() itself, the function cmd/atl/main.go calls.

import (
	"testing"

	"github.com/visterion/atlassian-cli/internal/cli"
)

func TestNewRootRegistersConvenienceCommands(t *testing.T) {
	for _, args := range [][]string{
		{"jira", "issue", "list"},
		{"jira", "issue", "view"},
		{"confluence", "page", "list"},
		{"confluence", "page", "view"},
		{"bitbucket", "repo", "list"},
		{"bitbucket", "pr", "list"},
		{"bitbucket", "pr", "view"},
	} {
		root := cli.NewRoot()
		found, _, err := root.Find(args)
		if err != nil {
			t.Fatalf("root command tree is missing %v: %v", args, err)
		}
		if found.Name() != args[len(args)-1] {
			t.Fatalf("root.Find(%v) resolved to %q, want the leaf command itself (an unregistered subtree still resolves to its nearest parent)", args, found.Name())
		}
	}
}
