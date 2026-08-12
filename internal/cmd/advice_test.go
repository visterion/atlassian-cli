package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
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

// isLoginAdvice reports whether the advice runs `atl login` (in either of
// its two registrations, top-level or under `atl auth`).
func isLoginAdvice(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			return false
		}
		if a == "login" {
			return true
		}
	}
	return false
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
	// A login is given --token-stdin automatically. §4.7 forbids a token
	// in argv, so no hint can name a command that supplies one, and
	// without it every login fails on "no terminal to prompt on" — which
	// would mask the far worse failure a login-shaped hint really has:
	// succeeding, and downgrading the context's credential_kind on the
	// way. Selected structurally (the subcommand is `login`), not by
	// matching the wording of any particular hint.
	args := append(fields[1:], extra...)
	if isLoginAdvice(args) && !containsString(args, "--token-stdin") {
		args = append(args, "--token-stdin")
	}
	root, out := adviceRoot(t, stdin)
	root.SetArgs(args)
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
			_, err := tokenFromStore(flagCmd(t, "acme"), "acme", cfg.Contexts["acme"], tc.product, bindingRequired)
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

			out, runErr := runAdvice(t, advice[0], "a-fixture-api-token-long-enough\n", map[string]string{
				"<host>":            "acme.atlassian.net",
				"<you@example.com>": "me@example.com",
			})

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

// TestMissingWorkspaceAdvisesACommandThatWorks pins final review X-5's
// first item. requireBitbucketWorkspace named two commands and both were
// wrong on the context the message is about:
//
//   - `atl context create --bitbucket-workspace` always fails, because
//     the context exists — that is how the message got printed at all.
//   - `atl login --bitbucket-workspace` exits 0 and rewrites
//     credential_kind to api-token on a bitbucket-oauth context, stranding
//     oauth.client_id and making the stored refresh token unreachable.
//
// So the assertion is not only that the advice runs, but that running it
// leaves the credential alone: recording a workspace is a config edit.
func TestMissingWorkspaceAdvisesACommandThatWorks(t *testing.T) {
	for _, kind := range []string{"bitbucket-oauth", "api-token"} {
		t.Run(kind, func(t *testing.T) {
			writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    email: me@example.com
    products:
      bitbucket:
        credential_kind: `+kind+`
        oauth:
          client_id: bb-client-1
`)
			t.Setenv("ATL_CONTEXT", "")
			useFakeStore(t)

			_, err := requireBitbucketWorkspace(&apiTarget{ContextName: "acme"})
			if err == nil {
				t.Fatal("a context without a workspace cannot serve atl bitbucket")
			}
			advice := backtickedCommands(err.Error())
			// The message also backticks `atl bitbucket` as the thing that
			// needs a workspace; only the runnable commands are of interest.
			var cmds []string
			for _, c := range advice {
				if len(strings.Fields(c)) >= 3 {
					cmds = append(cmds, c)
				}
			}
			if len(cmds) != 1 {
				t.Fatalf("exactly one way to fix this must be offered, got %q", advice)
			}
			// A token is on stdin so that a login-shaped hint would
			// *succeed* here rather than stop on a missing token: what
			// this test is about is the damage a successful one does.
			if out, runErr := runAdvice(t, cmds[0], "a-fixture-api-token-long-enough\n", map[string]string{"<workspace>": "ws"}); runErr != nil {
				t.Fatalf("the printed command %q does not work: %v (%s)", cmds[0], runErr, out)
			}

			after := loadConfigFile(t)
			if got := after.Contexts["acme"].BitbucketWorkspace; got != "ws" {
				t.Fatalf("bitbucket_workspace = %q after running the advice, want ws", got)
			}
			// Recording a workspace must not touch the credential.
			pc := productConfig(after.Contexts["acme"], product.Bitbucket)
			if pc.CredentialKind != kind {
				t.Fatalf("running the advice changed credential_kind from %q to %q: the stored credential is now unreachable", kind, pc.CredentialKind)
			}
			if pc.OAuth == nil || pc.OAuth.ClientID != "bb-client-1" {
				t.Fatalf("running the advice stranded the recorded client id: %+v", pc.OAuth)
			}
		})
	}
}

// TestAuthRefreshAdvisesTheContextItWasAskedAbout pins final review X-5's
// second item. `atl auth refresh --context other` printed a bare
// `atl login --renew`, which reads the *current* context — so on the two-
// context shape this command exists for, the advice replaced the token of
// the context the user was not asking about. The name is in hand at that
// line.
func TestAuthRefreshAdvisesTheContextItWasAskedAbout(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	stubProbe(t, product.KindClassicToken, nil)
	fake := useFakeStore(t)
	seed(t, fake, "acme", "jira")
	seed(t, fake, "other", "jira")
	before, _ := fake.Get(store.Key("acme", "jira", store.KindRefresh))

	out, _, err := runCommand(t, testRoot(t, newAuthRefreshCommand()), "", "refresh", "--context", "other")
	if err != nil {
		t.Fatal(err)
	}
	advice := backtickedCommands(out)
	if len(advice) == 0 {
		t.Fatalf("an api-token context must be told how to replace a token: %q", out)
	}
	for _, c := range advice {
		if !strings.Contains(c, "--context other") {
			t.Fatalf("advice %q acts on whichever context happens to be current, not on the one `--context other` asked about", c)
		}
		if runOut, runErr := runAdvice(t, c, "a-fixture-api-token-long-enough\n", nil); runErr != nil {
			t.Fatalf("the printed command %q does not work: %v (%s)", c, runErr, runOut)
		}
	}

	if got, _ := fake.Get(store.Key("other", "jira", store.KindRefresh)); got != "a-fixture-api-token-long-enough" {
		t.Fatalf("running the advice did not replace the token of the context it named, got %q", got)
	}
	if got, _ := fake.Get(store.Key("acme", "jira", store.KindRefresh)); got != before {
		t.Fatalf("running the advice replaced the *other* context's token (%q -> %q)", before, got)
	}
}

// TestRejectedCredentialHintNamesALoginThatKeepsTheProvider pins final
// review X-5's third item, the eleventh instance of advice that cannot
// work. internal/api's normaliser writes this hint on an RFC 6749
// credential error, which only a token endpoint produces — so it only ever
// fires on an OAuth context. It nevertheless printed `atl auth login`,
// with neither --oauth nor --context: on the very context that provoked it
// that takes the API-token path, exits 0, and rewrites credential_kind,
// stranding oauth.client_id and the stored refresh token.
//
// The fix cannot live in internal/api, which knows neither the context nor
// which of the two unrelated OAuth providers it is, so the command is
// carried on the resolved target. This test checks both halves: that the
// wiring reaches the hint at all, and that what it carries is a login that
// keeps the provider.
func TestRejectedCredentialHintNamesALoginThatKeepsTheProvider(t *testing.T) {
	writeConfig(t, `version: 1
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
`)
	t.Setenv("ATL_CONTEXT", "")
	useFakeStore(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"refresh token is invalid"}`))
	}))
	defer srv.Close()

	cfg := loadConfigFile(t)
	resolve := func(_ *cobra.Command, p product.Product) (*apiTarget, error) {
		return &apiTarget{
			ContextName:  "acme",
			BaseURL:      srv.URL,
			Client:       srv.Client(),
			Auth:         auth.NewAPIToken("me@example.com", "tok"),
			Allowlist:    allowAllHosts{},
			LoginCommand: loginCommandFor("acme", cfg.Contexts["acme"], p),
		}, nil
	}
	// All three paths that normalise an API error are covered: the single
	// request, the paginated one (internal/api/paginate.go has its own
	// NormalizeError call) and a convenience command (convenience.go has a
	// third). A hint fixed in one and missed in the other two is exactly
	// how eleven instances of this class accumulated.
	paths := []struct {
		name string
		run  func() error
	}{
		{"api", func() error {
			_, _, err := runCommand(t, testRoot(t, newAPICommand(resolve)), "", "api", "jira", "/rest/api/3/myself")
			return err
		}},
		{"api --paginate", func() error {
			_, _, err := runCommand(t, testRoot(t, newAPICommand(resolve)), "", "api", "jira", "/rest/api/3/search/jql", "--paginate")
			return err
		}},
		{"jira issue list", func() error {
			_, _, err := runCommand(t, testRoot(t, newJiraCommand(resolve)), "", "jira", "issue", "list")
			return err
		}},
		// runView normalises through its own NormalizeError call in
		// convenience.go, not through api.Paginate: without this case that
		// third wiring site can be deleted with a green suite.
		{"jira issue view", func() error {
			_, _, err := runCommand(t, testRoot(t, newJiraCommand(resolve)), "", "jira", "issue", "view", "ABC-1")
			return err
		}},
	}
	var err error
	for _, path := range paths {
		e := path.run()
		if e == nil {
			t.Fatalf("%s: a rejected credential must fail", path.name)
		}
		got := backtickedCommands(e.Error())
		if len(got) != 1 || !strings.Contains(got[0], "--context acme") {
			t.Fatalf("%s: the hint must name the login for the context whose credential was rejected, got %q from %v", path.name, got, e)
		}
		err = e
	}
	advice := backtickedCommands(err.Error())
	if len(advice) != 1 {
		t.Fatalf("the hint must name exactly one command, got %q from %v", advice, err)
	}
	if !strings.Contains(advice[0], "--context acme") {
		t.Fatalf("advice %q does not name the context whose credential was rejected", advice[0])
	}

	if out, runErr := runAdvice(t, advice[0], "a-fixture-api-token-long-enough\n", nil); runErr == nil {
		t.Logf("the advice completed: %s", out)
	}
	after := loadConfigFile(t)
	if got := productConfig(after.Contexts["acme"], product.Jira).CredentialKind; !isOAuthKind(got) {
		t.Fatalf("running the hint downgraded credential_kind to %q: the recorded client id and the stored refresh token are now unreachable", got)
	}
}

// TestEveryHintOnAFailingTargetNamesItsContext is the sweep for final
// review X-9, the "right provider, wrong context" half of the class. Twelve
// messages named the context in prose and then printed a bare command, so
// on a machine with more than one context the advice acted on whichever
// one happened to be current — for an OAuth hint, that means a browser
// flow authorising the wrong tenant.
//
// Rather than listing the twelve, this drives resolveTarget over the
// context shapes §4.2 allows, with a second context configured and
// *current*, and requires every command any resulting message prints to
// name the context the message is about. A hint added later is covered
// without anyone remembering to extend a list.
func TestEveryHintOnAFailingTargetNamesItsContext(t *testing.T) {
	// Each fixture is "acme", broken in one way, while "elsewhere" is the
	// current context: a bare command would act on elsewhere.
	const other = `
  elsewhere:
    site: elsewhere.atlassian.net
    cloud_id: cid-9
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: site
`
	cases := []struct {
		name    string
		acme    string
		product product.Product
		// seed runs against the fake store before resolveTarget, so a
		// case can get past an earlier guard (the C-1 site binding) and
		// reach the message it is actually about.
		seed func(t *testing.T, st store.Store, cc *config.Context)
	}{
		{
			name: "api-token context with no email",
			acme: `    site: acme.atlassian.net
    cloud_id: cid-1
    products:
      jira:
        credential_kind: api-token
        token_base: site
`,
			product: product.Jira,
		},
		{
			name: "api-token context with nothing in the store",
			acme: `    site: acme.atlassian.net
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
			name: "3LO context with no client id recorded",
			acme: `    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: atlassian-oauth
`,
			product: product.Jira,
		},
		{
			name: "3LO context with a bound site but no stored grant",
			acme: `    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: atlassian-oauth
        oauth:
          client_id: client-1
`,
			product: product.Jira,
			seed: func(t *testing.T, st store.Store, cc *config.Context) {
				bindSite(t, st, siteBindingKey("acme", cc, product.Jira), cc.Site)
			},
		},
		{
			name: "bitbucket-oauth context with no client id recorded",
			acme: `    bitbucket_workspace: ws
    products:
      bitbucket:
        credential_kind: bitbucket-oauth
`,
			product: product.Bitbucket,
		},
		{
			name: "bitbucket-oauth context with a bound site but no stored grant",
			acme: `    bitbucket_workspace: ws
    products:
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`,
			product: product.Bitbucket,
			seed: func(t *testing.T, st store.Store, cc *config.Context) {
				bindSite(t, st, siteBindingKey("acme", cc, product.Bitbucket), cc.Site)
			},
		},
		{
			name: "mixed context: jira over 3LO and bitbucket over an api token",
			acme: `    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    bitbucket_workspace: ws
    products:
      jira:
        credential_kind: atlassian-oauth
        oauth:
          client_id: client-1
      bitbucket:
        credential_kind: api-token
        token_base: site
`,
			product: product.Bitbucket,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeConfig(t, "version: 1\ncurrent-context: elsewhere\ncontexts:\n  acme:\n"+tc.acme+other)
			t.Setenv("ATL_CONTEXT", "")
			t.Setenv("ATL_TOKEN", "")
			stubProbe(t, product.KindClassicToken, nil)
			fake := useFakeStore(t)
			if tc.seed != nil {
				tc.seed(t, fake, loadConfigFile(t).Contexts["acme"])
			}

			// Two stages, because half of these shapes only fail when
			// the credential is actually reached: an OAuth context with
			// a recorded client id resolves fine and fails inside
			// Authenticator.Apply, which is where internal/auth's own
			// mustGet messages live.
			target, err := resolveTarget(flagCmd(t, "acme"), tc.product)
			if err == nil {
				req, reqErr := http.NewRequest(http.MethodGet, "https://example.com", nil)
				if reqErr != nil {
					t.Fatal(reqErr)
				}
				err = target.Auth.Apply(req)
			}
			if err == nil {
				t.Fatal("this fixture is broken on purpose and must not produce a usable credential")
			}
			cmds := backtickedCommands(err.Error())
			if len(cmds) == 0 {
				t.Fatalf("a message about a broken context must say what to run: %v", err)
			}
			for _, c := range cmds {
				if len(strings.Fields(c)) < 2 || strings.Fields(c)[0] != "atl" {
					continue // prose in backticks, e.g. a config key
				}
				if !strings.Contains(c, "--context acme") {
					t.Errorf("advice %q names no context, so it acts on %q, the current one, instead of the context the message is about (%v)", c, "elsewhere", err)
				}
			}
		})
	}
}
