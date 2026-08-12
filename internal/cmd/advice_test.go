package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/product"
)

// Advice that cannot work is this codebase's most-repeated defect: eleven
// instances found across five review rounds, each one declared swept.
// String-matching a hint never caught any of them — rounds 4 and 5 only
// caught theirs by *running* the command the message printed. This file
// holds the machinery for doing that and the tests that use it.
//
// The rule these tests enforce: a message that names a command must name
// one atl accepts on the very context the message is about, and running it
// must move that context towards working rather than away from it.

// adviceRoot builds a root carrying every command a hint could name, with
// the same persistent flags internal/cli.NewRoot registers. Nothing is
// selected by subcommand name here on purpose: the advice is executed
// verbatim, so a hint that names a subcommand atl does not have fails.
func adviceRoot(t *testing.T, stdin string) (*cobra.Command, *strings.Builder) {
	t.Helper()
	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	RegisterStoreFlags(root.PersistentFlags())
	root.AddCommand(
		NewAPICommand(),
		NewAuthCommand(),
		NewConfigCommand(),
		NewContextCommand(),
		NewLoginCommand(),
		NewLogoutCommand(),
		NewWhoamiCommand(),
	)
	var out strings.Builder
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(stdin))
	return root, &out
}

// runAdvice executes the command string a message printed, after filling
// in the <placeholders> atl cannot know. It returns the command's own
// output and error so a caller can assert on both.
func runAdvice(t *testing.T, advice, stdin string, subst map[string]string, extra ...string) (string, error) {
	t.Helper()
	for k, v := range subst {
		advice = strings.ReplaceAll(advice, k, v)
	}
	fields := strings.Fields(advice)
	if len(fields) == 0 || fields[0] != "atl" {
		t.Fatalf("advice %q is not an atl command", advice)
	}
	if rest := strings.Join(fields, " "); strings.Contains(rest, "<") {
		t.Fatalf("advice %q still carries an unfilled placeholder", advice)
	}
	root, out := adviceRoot(t, stdin)
	root.SetArgs(append(fields[1:], extra...))
	err := root.Execute()
	return out.String(), err
}

// TestMissingCredentialAdvisesALoginThatWorks pins final review X-3's
// second half on the four context shapes §4.2 allows. The first draft of
// this message printed `atl login --renew --context … --product …`, which
// atl refuses outright on a context whose product has no section in the
// config yet — the exact shape `atl context create` leaves behind — and on
// an OAuth context the API-token form would exit 0 while rewriting
// credential_kind to api-token, stranding the recorded client id.
func TestMissingCredentialAdvisesALoginThatWorks(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		product product.Product
		// oauth is true when the context authenticates p over OAuth, where
		// running the advice to completion would need a browser: the
		// assertion is then that atl stays on the OAuth route rather than
		// silently downgrading the context.
		oauth bool
	}{
		{
			name: "context create leaves no product section at all",
			config: `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
`,
			product: product.Jira,
		},
		{
			name: "plain api-token context",
			config: `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: site
`,
			product: product.Jira,
		},
		{
			name: "jira over atlassian 3LO",
			config: `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: atlassian-oauth
        oauth:
          client_id: client-1
`,
			product: product.Jira,
			oauth:   true,
		},
		{
			name: "bitbucket-only context over bitbucket oauth",
			config: `version: 1
current-context: acme
contexts:
  acme:
    bitbucket_workspace: ws
    products:
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`,
			product: product.Bitbucket,
			oauth:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeConfig(t, tc.config)
			t.Setenv("ATL_CONTEXT", "")
			t.Setenv("ATL_TOKEN", "")
			t.Setenv("ATL_STORE", "insecure")
			t.Setenv("ATL_STORE_FILE", configDir(t)+"/credentials.json")
			stubProbe(t, product.KindClassicToken, nil)
			fake := useFakeStore(t)

			cfg := loadConfigFile(t)
			_, err := tokenFromStore(flagCmd(t, "acme"), "acme", cfg.Contexts["acme"], tc.product)
			if err == nil {
				t.Fatal("an empty store has no credential to hand out")
			}
			advice := backtickedCommands(err.Error())
			if len(advice) != 1 {
				t.Fatalf("the message must name exactly one command to run, got %q from %v", advice, err)
			}

			// The advice must at minimum name the context it is about,
			// or it acts on whichever context happens to be current.
			if !strings.Contains(advice[0], "--context acme") {
				t.Fatalf("advice %q does not name the context it is about", advice[0])
			}

			// --token-stdin is appended rather than expected in the
			// message: §4.7 forbids a token in argv, so no hint can name
			// a command that supplies one, and this is the flag §4.4's
			// own headless recipe adds. It is inert on the OAuth route.
			out, runErr := runAdvice(t, advice[0], "a-fixture-api-token-long-enough\n", map[string]string{
				"<host>":            "acme.atlassian.net",
				"<you@example.com>": "me@example.com",
			}, "--token-stdin")

			if tc.oauth {
				// An OAuth login cannot complete without a browser here,
				// so what is asserted is the route: atl must not have
				// taken the API-token path, which exits 0 and rewrites
				// credential_kind, stranding the recorded client id.
				after := loadConfigFile(t)
				if got := productConfig(after.Contexts["acme"], tc.product).CredentialKind; !isOAuthKind(got) {
					t.Fatalf("running the advice downgraded credential_kind to %q: the recorded client id and the stored refresh token are now unreachable (%s)", got, out)
				}
				return
			}
			if runErr != nil {
				t.Fatalf("the printed command %q does not work: %v (%s)", advice[0], runErr, out)
			}
			// And it left a credential where the failing read was looking.
			if got, err := fake.Get(store.Key("acme", string(tc.product), store.KindRefresh)); err != nil || got == "" {
				t.Fatalf("the advice ran but stored no %s credential for acme: %v", tc.product, err)
			}
		})
	}
}
