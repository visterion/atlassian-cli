package cmd

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Help text that names a command or a flag atl does not have is this
// codebase's most-repeated defect (see advice_test.go: eleven instances
// across five review rounds, each declared swept). String-matching an
// example never caught one of them; running it did. So every line of every
// Example block in the tree is executed here, through a real cobra root,
// exactly as written.
//
// What is asserted is deliberately narrow but unfakeable: the example must
// not fail with a *usage* error. An example naming a subcommand that does
// not exist, a flag that does not exist, a shorthand that is not registered,
// or the wrong number of positional arguments cannot pass. What the example
// then fails on — a missing credential, an absent file, an empty stdin — is
// the environment, not the documentation, and is allowed.
//
// The seams this package already owns (openStore, fetchCloudID,
// probeCredentialKind) are stubbed so no example reaches the network or a
// real keyring; that is why this test lives in package cmd, and why the root
// command's own help text lives in root_help.go rather than in internal/cli.

// exampleSeedConfig is the config every example runs against: one fully
// configured context named "acme", current, and a second one to be renamed
// or deleted. No credential is ever stored, so anything that would talk to
// Atlassian stops at the credential instead.
const exampleSeedConfig = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: 00000000-0000-0000-0000-000000000000
    email: you@example.com
    bitbucket_workspace: my-workspace
    products:
      jira:
        credential_kind: api-token
        token_base: site
      confluence:
        credential_kind: api-token
        token_base: site
      bitbucket:
        credential_kind: api-token
  old-tenant:
    site: old.atlassian.net
    cloud_id: 00000000-0000-0000-0000-000000000001
    email: you@example.com
`

// exampleRoot builds the same command tree internal/cli.NewRoot builds,
// including the root command's own help text. Nothing is selected by name:
// an example is executed verbatim from the top, so a line naming a
// subcommand atl does not have fails here.
func exampleRoot(t *testing.T) (*cobra.Command, *strings.Builder) {
	t.Helper()
	root := &cobra.Command{
		Use:           "atl",
		Short:         RootShort,
		Long:          RootLong,
		Example:       RootExample,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	RegisterGlobalFlags(root.PersistentFlags())
	root.AddCommand(
		NewAPICommand(),
		NewVersionCommand(),
		NewCompletionCommand(),
		NewAuthCommand(),
		NewConfigCommand(),
		NewContextCommand(),
		NewJiraCommand(),
		NewConfluenceCommand(),
		NewBitbucketCommand(),
		NewLoginCommand(),
		NewLogoutCommand(),
		NewWhoamiCommand(),
	)
	var out strings.Builder
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(""))
	return root, &out
}

// usageFailures are the error shapes that mean the help text itself is
// wrong: a command, flag or argument count that does not exist. Anything
// else is the environment this test runs in.
var usageFailures = []string{
	"unknown command",
	"unknown flag",
	"unknown shorthand flag",
	"unknown product",
	"flag needs an argument",
	"arg(s), received",
	"accepts at most",
	"accepts between",
	"requires at least",
	"requires exactly",
	"invalid argument",
	"unknown config key",
	"unknown store mode",
	"expected key=value",
	"expected key:value",
}

// exampleCommand is one runnable command line lifted out of an Example
// block, with the command it belongs to for the failure message.
type exampleCommand struct {
	path string // e.g. "atl api"
	line string // the example line as printed
	args []string
}

// collectExamples walks the tree and turns every Example block into the
// commands it contains. A non-comment line that contains no atl command at
// all is a failure: it would be text nothing verifies.
func collectExamples(t *testing.T, root *cobra.Command) []exampleCommand {
	t.Helper()
	var out []exampleCommand
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		if c.Example == "" {
			return
		}
		for _, line := range strings.Split(c.Example, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			cmds := atlCommandsIn(trimmed)
			if len(cmds) == 0 {
				t.Errorf("`%s` has an example line that runs no atl command: %q", c.CommandPath(), trimmed)
				continue
			}
			for _, args := range cmds {
				out = append(out, exampleCommand{path: c.CommandPath(), line: trimmed, args: args})
			}
		}
	}
	walk(root)
	return out
}

// atlCommandsIn extracts every `atl …` invocation from one shell line: the
// segments of a pipeline, minus any VAR=value prefix, keeping only those
// that actually run atl. `printf … | atl login --token-stdin` therefore
// contributes the atl half and drops the printf.
func atlCommandsIn(line string) [][]string {
	var out [][]string
	for _, segment := range strings.Split(line, "|") {
		fields := splitArgs(segment)
		for len(fields) > 0 && strings.Contains(fields[0], "=") && !strings.HasPrefix(fields[0], "-") {
			fields = fields[1:] // an environment assignment prefix
		}
		if len(fields) == 0 || fields[0] != "atl" {
			continue
		}
		out = append(out, fields[1:])
	}
	return out
}

// splitArgs splits a command line on whitespace, honouring the single and
// double quotes the examples use for jq expressions and JQL.
func splitArgs(s string) []string {
	var (
		fields []string
		cur    strings.Builder
		quote  rune
		open   bool
	)
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
				continue
			}
			cur.WriteRune(r)
		case r == '\'' || r == '"':
			quote = r
			open = true
		case r == ' ' || r == '\t':
			if cur.Len() > 0 || open {
				fields = append(fields, cur.String())
				cur.Reset()
				open = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 || open {
		fields = append(fields, cur.String())
	}
	return fields
}

// TestEveryExampleRuns executes every example in the command tree.
func TestEveryExampleRuns(t *testing.T) {
	tree, _ := exampleRoot(t)
	examples := collectExamples(t, tree)
	if len(examples) < 40 {
		t.Fatalf("only %d example commands were found in the whole tree; the help is supposed to carry examples on every non-trivial command", len(examples))
	}

	for _, ex := range examples {
		t.Run(ex.path+": "+ex.line, func(t *testing.T) {
			if strings.ContainsAny(ex.line, "<>") {
				t.Fatalf("`%s` has an example with an unfilled placeholder, which nothing can run: %q", ex.path, ex.line)
			}
			isolateExampleEnvironment(t)

			root, out := exampleRoot(t)
			root.SetArgs(ex.args)
			err := root.Execute()
			if err == nil {
				return
			}
			for _, bad := range usageFailures {
				if strings.Contains(err.Error(), bad) {
					t.Fatalf("the example `%s` printed by `%s --help` does not work: %v\n%s", ex.line, ex.path, err, out.String())
				}
			}
		})
	}
}

// isolateExampleEnvironment gives one example run its own config directory,
// an empty credential store and stubbed network seams, so that running it
// can neither reach Atlassian nor depend on the developer's own login.
func isolateExampleEnvironment(t *testing.T) {
	t.Helper()
	writeConfig(t, exampleSeedConfig)
	for _, key := range []string{"ATL_CONTEXT", "ATL_SITE", "ATL_TOKEN", "ATL_JIRA_TOKEN", "ATL_CONFLUENCE_TOKEN", "ATL_BITBUCKET_TOKEN", "ATL_STORE", "ATL_STORE_FILE", "ATL_STORE_PASSPHRASE"} {
		t.Setenv(key, "")
	}
	useFakeStore(t)
	stubProbe(t, "classic-token", nil)

	prevCloudID := fetchCloudID
	fetchCloudID = func(context.Context, *http.Client, string) (string, error) {
		return "00000000-0000-0000-0000-0000000000ff", nil
	}
	t.Cleanup(func() { fetchCloudID = prevCloudID })

	// A browser flow must never be reached from an example — every OAuth
	// example stops on its client secret first — but if one ever did, this
	// keeps the failure to milliseconds and to this process.
	prevTimeout, prevOpener := browserFlowTimeout, browserOpener
	browserFlowTimeout = time.Millisecond
	browserOpener = func(string) error { return nil }
	t.Cleanup(func() { browserFlowTimeout, browserOpener = prevTimeout, prevOpener })
}

// TestEveryNonTrivialCommandHasExamples is the other half: an example that
// is never written cannot be wrong, and that is exactly how a command ends
// up undocumented. Every command that does something — everything except
// the pure groupings cobra adds itself — carries an Example block.
func TestEveryNonTrivialCommandHasExamples(t *testing.T) {
	root, _ := exampleRoot(t)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		if c.Name() == "help" || c.Hidden {
			return
		}
		if c.Example == "" {
			t.Errorf("`%s` has no Example block; an agent pattern-matches examples before it reads prose", c.CommandPath())
		}
	}
	walk(root)
}

// TestEveryFlagIsDocumented pins the other half of "usable without a
// manual": a flag whose usage string is a bare restatement of its name
// explains nothing. The threshold is deliberately low — it catches the
// empty and the two-word case, not style.
func TestEveryFlagIsDocumented(t *testing.T) {
	root, _ := exampleRoot(t)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if f.Name == "help" || f.Hidden {
				return
			}
			if len(strings.Fields(f.Usage)) < 6 {
				t.Errorf("`%s --%s` is documented as %q, which is not enough to use it without reading the source", c.CommandPath(), f.Name, f.Usage)
			}
		})
	}
	walk(root)
}
