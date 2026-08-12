package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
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
