package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestEveryCommandDocumentsThePositionalsItAccepts pins final review X-7.
// `atl auth logout` and `atl auth refresh` both consumed a positional
// context name and neither said so in its Use line, while every sibling
// that takes one does (`context show [NAME]`, `context delete [NAME]`) --
// so the only way to learn the argument existed was to read the RunE.
//
// The check is structural rather than a list of known commands: it asks
// each leaf command's own Args validator whether one positional is
// acceptable, and requires the Use line to name it if so. A new command
// that quietly grows an argument fails here without anyone remembering to
// extend a fixture.
func TestEveryCommandDocumentsThePositionalsItAccepts(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		// Parents are skipped: `atl auth` and `atl context` accept
		// arbitrary args only so rejectUnknownSubcommand can name the
		// typo, which is not an argument to document.
		if c.HasSubCommands() || c.Args == nil {
			return
		}
		if c.Args(c, []string{"an-argument"}) != nil {
			return // rejects a positional, so there is nothing to document
		}
		if len(strings.Fields(c.Use)) < 2 {
			t.Errorf("`%s` accepts a positional argument but its Use line (%q) does not name it; siblings spell it `NAME` when required and `[NAME]` when optional", c.CommandPath(), c.Use)
		}
	}
	walk(NewRoot())
}

// TestSharedFlagsReadTheSameOnEveryCommand pins final review X-8.
// `atl login` and `atl context create` write the same four config fields
// through the same four flags, and three of them already carried identical
// help. --email did not ("Atlassian account email" against "Atlassian
// account email (the Basic-auth user for an API token)"), so the same flag
// read as two different things depending on which command a user asked.
func TestSharedFlagsReadTheSameOnEveryCommand(t *testing.T) {
	root := NewRoot()
	login, _, err := root.Find([]string{"login"})
	if err != nil {
		t.Fatal(err)
	}
	create, _, err := root.Find([]string{"context", "create"})
	if err != nil {
		t.Fatal(err)
	}

	shared := 0
	login.Flags().VisitAll(func(f *pflag.Flag) {
		other := create.Flags().Lookup(f.Name)
		if other == nil {
			return
		}
		shared++
		if f.Usage != other.Usage {
			t.Errorf("--%s reads differently on the two commands that write the same config field:\n  atl login:          %q\n  atl context create: %q", f.Name, f.Usage, other.Usage)
		}
	})
	// A guard against the test passing because the two command objects
	// stopped sharing any flag at all.
	if shared < 4 {
		t.Fatalf("only %d flags are shared between atl login and atl context create; --site, --email, --cloud-id and --bitbucket-workspace are expected", shared)
	}
}
