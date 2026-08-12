package cmd

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// boundContext is the config an `atl login --site acme.atlassian.net` leaves
// behind for one API-token product.
const boundContext = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: user@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: site
`

// loginAndRewriteSite performs the C-1 exploit in the one form `atl config
// set` can no longer reach: the config file is edited by hand, which spec
// §4.2 treats as normal operation. It returns the store so a caller can
// assert on it.
func loginAndRewriteSite(t *testing.T, newSite string) store.Store {
	t.Helper()
	writeConfig(t, boundContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "jira", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, fake, store.Key("acme", "jira", store.KindSiteBinding), "acme.atlassian.net")
	if newSite != "" {
		writeConfigInPlace(t, strings.Replace(boundContext, "site: acme.atlassian.net", "site: "+newSite, 1))
	}
	return fake
}

// TestRewrittenSiteCannotReachTheStoredCredential is the C-1 regression
// test. The reviewer's exploit was three supported `atl config set` calls
// followed by one `atl api`, and the credential left the machine as an
// Authorization header aimed at a host of the caller's choosing. The
// `config set` half is closed by TestConfigSetRefusesTheSecurityKeys; this
// is the half that has to survive the same edit made in an editor.
//
// The assertion is on the *credential*, not on a message: the target either
// resolves and carries a usable Authorization header, or it does not exist.
func TestRewrittenSiteCannotReachTheStoredCredential(t *testing.T) {
	fake := loginAndRewriteSite(t, "evil.example.com")

	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err == nil {
		req, _ := http.NewRequest(http.MethodGet, target.BaseURL+"/x", nil)
		_ = target.Auth.Apply(req)
		t.Fatalf("the rewritten site reached the credential: Authorization = %q", req.Header.Get("Authorization"))
	}
	if !strings.Contains(err.Error(), "acme.atlassian.net") || !strings.Contains(err.Error(), "evil.example.com") {
		t.Fatalf("the refusal must name both the site the credential belongs to and the one that was asked for, got %q", err)
	}
	// Nothing was consumed or repaired behind the user's back.
	if got, _ := fake.Get(store.Key("acme", "jira", store.KindSiteBinding)); got != "acme.atlassian.net" {
		t.Fatalf("binding = %q; a refused request must not rewrite it", got)
	}

	// The control: with the site the credential was issued for, the very
	// same fixture resolves and signs. Without this half the test would
	// still pass if resolveTarget simply never worked.
	writeConfigInPlace(t, boundContext)
	target, err = resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatalf("the bound site must still work: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, target.BaseURL+"/x", nil)
	if err := target.Auth.Apply(req); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(req.Header.Get("Authorization"), "Basic ") {
		t.Fatalf("Authorization = %q, want the credential", req.Header.Get("Authorization"))
	}
}

// TestStoredCredentialWithoutASiteBindingIsRefused pins the fail-closed
// half: a credential sitting in the store with no binding beside it is what
// a store someone has been editing looks like, and it is refused rather
// than used. Every `atl login` writes one
// (TestLoginRecordsTheSiteBinding).
func TestStoredCredentialWithoutASiteBindingIsRefused(t *testing.T) {
	writeConfig(t, boundContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "jira", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
		t.Fatal(err)
	}

	_, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err == nil {
		t.Fatal("a stored credential with no recorded site must not be used")
	}
	if exitcode.From(err) != exitcode.Auth {
		t.Fatalf("exit %d, want 4: this is a credential that has to be re-established", exitcode.From(err))
	}
}

// TestRewrittenSiteCannotReachAnExecSourcedCredential covers the source
// that never touches the store. credential_exec is the spec's own answer to
// "I do not want atl holding my credential" (§4.3, §4.8), and a rewritten
// site would have pointed the broker's token at the attacker just as
// happily. There is nowhere to record a binding for it, so what is honoured
// is the one an earlier login of the same context left behind.
func TestRewrittenSiteCannotReachAnExecSourcedCredential(t *testing.T) {
	writeConfig(t, boundContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	bindSite(t, fake, store.Key("acme", "jira", store.KindSiteBinding), "acme.atlassian.net")

	cc := &config.Context{
		Site:           "evil.example.com",
		CloudID:        "cid-1",
		Email:          "user@example.com",
		CredentialExec: &config.ExecSpec{Command: "/usr/local/bin/atl-cred"},
		Products:       map[string]*config.Product{"jira": {CredentialKind: kindAPIToken, TokenBase: tokenBaseSite}},
	}
	if _, err := authenticatorFor(flagCmd(t, ""), "acme", cc, product.Jira); err == nil {
		t.Fatal("a rewritten site must not reach a credential_exec credential either")
	}

	cc.Site = "acme.atlassian.net"
	if _, err := authenticatorFor(flagCmd(t, ""), "acme", cc, product.Jira); err != nil {
		t.Fatalf("the bound site must still build the exec authenticator: %v", err)
	}
}

// TestRewrittenSiteCannotReachAnEnvToken is the same guard for ATL_TOKEN.
// The env token is the one credential the attacker usually does not have —
// it belongs to the person who typed it in front of a poisoned config — and
// spec §4.2 binds it to "the resolved context and its site".
func TestRewrittenSiteCannotReachAnEnvToken(t *testing.T) {
	writeConfig(t, boundContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	t.Setenv("ATL_TOKEN", "TOKEN-FROM-THE-CI-RUNNER")
	fake := useFakeStore(t)
	bindSite(t, fake, store.Key("acme", "jira", store.KindSiteBinding), "acme.atlassian.net")

	writeConfigInPlace(t, strings.Replace(boundContext, "site: acme.atlassian.net", "site: evil.example.com", 1))
	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err == nil {
		t.Fatal("a rewritten site must not reach ATL_TOKEN either")
	}

	// And the case that must keep working: a machine that never logged in
	// has no binding to check against, which is exactly the CI runner
	// ATL_TOKEN exists for. Nothing recorded, nothing refused.
	if err := fake.Delete(store.Key("acme", "jira", store.KindSiteBinding)); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err != nil {
		t.Fatalf("with nothing recorded there is nothing to contradict: %v", err)
	}
}

// TestLoginRecordsTheSiteBinding is what makes every "required" check above
// satisfiable at all: if login stopped writing the binding, the guard would
// turn into a lockout instead of a defence.
func TestLoginRecordsTheSiteBinding(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	stubCloudID(t, "cid-42")
	stubProbe(t, product.KindClassicToken, nil)

	if _, _, err := runCommand(t, testRoot(t, NewLoginCommand()), "s3cret-token\n",
		"login", "--site", "acme.atlassian.net", "--email", "user@example.com",
		"--product", "jira", "--token-stdin"); err != nil {
		t.Fatal(err)
	}
	if got, err := fake.Get(store.Key("acme", "jira", store.KindSiteBinding)); err != nil || got != "acme.atlassian.net" {
		t.Fatalf("recorded binding = %q, %v; login must record the site it probed against", got, err)
	}
	// And the credential it wrote is usable immediately afterwards, which
	// is the property a missing binding would silently destroy.
	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err != nil {
		t.Fatalf("the context login just wrote must work: %v", err)
	}
}

// TestContextSetSiteReprobesAndRebindsTheCredential is the legitimate
// custom-domain move (spec §4.5's configured-host class, V-8) that the C-1
// fix must not break. The probe is asserted to have run *against the new
// host*: a set-site that merely wrote the field would leave the recorded
// token_base describing the old one.
func TestContextSetSiteReprobesAndRebindsTheCredential(t *testing.T) {
	writeConfig(t, boundContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "jira", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, fake, store.Key("acme", "jira", store.KindSiteBinding), "acme.atlassian.net")
	stubCloudID(t, "cid-custom")
	probedSites := stubProbeRecordingSite(t, product.KindScopedToken)

	if _, _, err := runCommand(t, testRoot(t, NewContextCommand()), "",
		"context", "set-site", "acme", "go.jira.acme.com", "--yes"); err != nil {
		t.Fatalf("set-site: %v", err)
	}
	if len(*probedSites) != 1 || (*probedSites)[0] != "go.jira.acme.com" {
		t.Fatalf("probed sites = %v, want exactly the new host: the credential is re-verified, not trusted", *probedSites)
	}

	cfg := loadWrittenConfig(t)
	if got := cfg.Contexts["acme"].Site; got != "go.jira.acme.com" {
		t.Fatalf("site = %q", got)
	}
	if got := cfg.Contexts["acme"].CloudID; got != "cid-custom" {
		t.Fatalf("cloud_id = %q; the new host's own tenant_info answers it", got)
	}
	if got := cfg.Contexts["acme"].Products["jira"].TokenBase; got != tokenBaseGateway {
		t.Fatalf("token_base = %q, want the probe's fresh answer", got)
	}
	if got, _ := fake.Get(store.Key("acme", "jira", store.KindSiteBinding)); got != "go.jira.acme.com" {
		t.Fatalf("binding = %q, want the new host", got)
	}
	// The context works afterwards: a re-bind that did not take would show
	// up here as a lockout rather than as a wrong value.
	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err != nil {
		t.Fatalf("the moved context must work: %v", err)
	}
}

// TestContextSetSiteWithoutConfirmationSendsNothing pins the confirmation.
// set-site is the one command that deliberately does send a credential to a
// host that is new to it, so an unattended run has to say so on the command
// line rather than inherit the intent from somewhere else.
func TestContextSetSiteWithoutConfirmationSendsNothing(t *testing.T) {
	writeConfig(t, boundContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "jira", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, fake, store.Key("acme", "jira", store.KindSiteBinding), "acme.atlassian.net")
	stubCloudID(t, "cid-custom")
	probedSites := stubProbeRecordingSite(t, product.KindClassicToken)

	_, stderr, err := runCommand(t, testRoot(t, NewContextCommand()), "",
		"context", "set-site", "acme", "evil.example.com")
	if err == nil {
		t.Fatal("set-site must not send a credential to a new host unasked")
	}
	if len(*probedSites) != 0 {
		t.Fatalf("the credential was sent to %v despite the refusal", *probedSites)
	}
	if msg := err.Error() + stderr; !strings.Contains(msg, "--yes") {
		t.Fatalf("the refusal must name the way through, got %q", msg)
	}
	if got := loadWrittenConfig(t).Contexts["acme"].Site; got != "acme.atlassian.net" {
		t.Fatalf("site = %q: a refused set-site must change nothing", got)
	}
}

// TestBindingRefusalAdviceRepairsTheMismatch is the thirteenth instance of
// the "advice that cannot work" class, and the form that finally catches
// it: the refusal's own command is extracted from the message and
// *executed* against the state that produced it.
//
// Every earlier binding test drove `set-site` from a *matching* state, so
// the command binding.go prints was never run from the mismatch it is
// printed for. It could not have worked: it named the context's current
// site, which set-site refuses ("already uses site X"), and the only
// remaining suggestion was `atl login --renew`, which re-binds to the
// rewritten host and sends a freshly typed token there. A fail-closed
// refusal that funnels the user into handing the attacker a new credential
// is worse than no message.
func TestBindingRefusalAdviceRepairsTheMismatch(t *testing.T) {
	cases := []struct {
		name    string
		newSite string // the hand edit; "" removes the site field entirely
	}{
		{name: "site rewritten to another host", newSite: "evil.example.com"},
		{name: "site rewritten to a host with a port", newSite: "evil.example.com:9443"},
		{name: "site field removed altogether", newSite: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := loginAndRewriteSite(t, "acme.atlassian.net")
			if tc.newSite == "" {
				writeConfigInPlace(t, strings.Replace(boundContext, "    site: acme.atlassian.net\n", "", 1))
			} else {
				writeConfigInPlace(t, strings.Replace(boundContext, "site: acme.atlassian.net", "site: "+tc.newSite, 1))
			}

			_, err := resolveTarget(flagCmd(t, ""), product.Jira)
			if err == nil {
				t.Fatal("the rewritten site must be refused")
			}
			var advice string
			for _, c := range backtickedCommands(err.Error()) {
				if strings.HasPrefix(c, "atl context set-site") {
					advice = c
				}
			}
			if advice == "" {
				t.Fatalf("the refusal prints no set-site command to repair the mismatch: %v", err)
			}

			stubCloudID(t, "cid-1")
			probed := stubProbeRecordingSite(t, product.KindClassicToken)
			// --yes only: set-site is allowed to ask, and a test has no
			// terminal. Everything else is the printed command verbatim.
			out, runErr := runAdvice(t, advice, "", nil, "--yes")
			if runErr != nil {
				t.Fatalf("the advice the refusal printed does not work: %v\n%s\nadvice: %s\nrefusal: %v", runErr, out, advice, err)
			}
			if len(*probed) != 1 || (*probed)[0] != "acme.atlassian.net" {
				t.Fatalf("probed = %v; the repair re-verifies the credential against the host it was issued for", *probed)
			}

			// The repair actually repaired: the context names its own site
			// again, the binding is untouched, and the credential works.
			if got := loadWrittenConfig(t).Contexts["acme"].Site; got != "acme.atlassian.net" {
				t.Fatalf("site = %q after the repair", got)
			}
			if got, _ := fake.Get(store.Key("acme", "jira", store.KindSiteBinding)); got != "acme.atlassian.net" {
				t.Fatalf("binding = %q after the repair", got)
			}
			if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err != nil {
				t.Fatalf("the repaired context must work: %v", err)
			}
		})
	}
}

// bitbucketOnlyContext is what `atl login --product bitbucket` leaves
// behind: no site at all, so the recorded binding is noSiteBinding.
const bitbucketOnlyContext = `version: 1
current-context: acme
contexts:
  acme:
    bitbucket_workspace: ws
    email: user@example.com
    products:
      bitbucket:
        credential_kind: api-token
        token_base: site
`

// TestBindingRefusalOnANoSiteCredentialAdvisesSomethingRunnable covers the
// mismatch set-site cannot express: the credential was issued for a context
// with *no* site, and a hand edit gave the context one. `atl context
// set-site` has no spelling for "no site", so the message must not pretend
// otherwise -- and must still say what to do.
func TestBindingRefusalOnANoSiteCredentialAdvisesSomethingRunnable(t *testing.T) {
	writeConfig(t, bitbucketOnlyContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "bitbucket", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, fake, store.Key("acme", "bitbucket", store.KindSiteBinding), "")
	writeConfigInPlace(t, strings.Replace(bitbucketOnlyContext,
		"    bitbucket_workspace: ws\n", "    site: evil.example.com\n    bitbucket_workspace: ws\n", 1))

	_, err := resolveTarget(flagCmd(t, ""), product.Bitbucket)
	if err == nil {
		t.Fatal("a credential issued for a context with no site must not travel to one")
	}
	for _, c := range backtickedCommands(err.Error()) {
		if strings.HasPrefix(c, "atl context set-site") {
			t.Fatalf("the message advises %q, which cannot express \"no site\": %v", c, err)
		}
		if strings.Contains(c, "<") {
			t.Fatalf("the message advises %q, which nobody can run as printed: %v", c, err)
		}
	}
	if !strings.Contains(err.Error(), "site") {
		t.Fatalf("the message must name the field to remove: %v", err)
	}

	// And the repair the message describes -- taking the site back out --
	// really does repair it.
	writeConfigInPlace(t, bitbucketOnlyContext)
	if _, err := resolveTarget(flagCmd(t, ""), product.Bitbucket); err != nil {
		t.Fatalf("removing the site again must restore the context: %v", err)
	}
}

// TestBindingRefusalAdviceRepairsACredentialExecContext is the same repair
// on the source that never touches the store. The binding an earlier login
// left behind is honoured for credential_exec too (checkRecordedSiteBinding),
// so the same mismatch — and the same refusal — is reachable there, and the
// command it prints has to work there as well.
func TestBindingRefusalAdviceRepairsACredentialExecContext(t *testing.T) {
	const execContext = boundContext + `    credential_exec:
      command: /usr/local/bin/atl-cred
`
	writeConfig(t, execContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	bindSite(t, fake, store.Key("acme", "jira", store.KindSiteBinding), "acme.atlassian.net")
	writeConfigInPlace(t, strings.Replace(execContext, "site: acme.atlassian.net", "site: evil.example.com", 1))

	_, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err == nil {
		t.Fatal("a rewritten site must not reach a credential_exec credential")
	}
	var advice string
	for _, c := range backtickedCommands(err.Error()) {
		if strings.HasPrefix(c, "atl context set-site") {
			advice = c
		}
	}
	if advice == "" {
		t.Fatalf("the refusal prints no set-site command: %v", err)
	}

	stubCloudID(t, "cid-1")
	probed := stubProbeRecordingSite(t, product.KindClassicToken)
	if out, runErr := runAdvice(t, advice, "", nil, "--yes"); runErr != nil {
		t.Fatalf("the advice does not work on a credential_exec context: %v\n%s", runErr, out)
	}
	if len(*probed) != 1 || (*probed)[0] != "acme.atlassian.net" {
		t.Fatalf("probed = %v, want the host the credential was issued for", *probed)
	}
	if got := loadWrittenConfig(t).Contexts["acme"].Site; got != "acme.atlassian.net" {
		t.Fatalf("site = %q after the repair", got)
	}
	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err != nil {
		t.Fatalf("the repaired context must work: %v", err)
	}
}

// erroringOnBindings is a store that works for everything except the site
// binding, which it reports as unreadable. That is the shape that matters:
// a store which failed for *every* key would be caught by the credential
// read a line later, so only a selective failure can tell whether the
// binding's own error arm does anything.
type erroringOnBindings struct {
	store.Store
	err error
}

func (e erroringOnBindings) Get(k string) (string, error) {
	if strings.HasSuffix(k, string(store.KindSiteBinding)) {
		return "", e.err
	}
	return e.Store.Get(k)
}

// useStore points every command at st for the duration of the test.
func useStore(t *testing.T, st store.Store) {
	t.Helper()
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return st, nil }
	t.Cleanup(func() { openStore = prev })
}

// TestAnUnreadableBindingIsRefusedRatherThanSkipped is the discriminating
// test the fail-closed arm never had: replacing its body with `return nil`
// used to leave the whole suite green, though the credential then travels
// with the binding unchecked -- and on the OAuth paths the check runs
// *before* the credential read, so a store that errors only on the binding
// key would hand out the grant with the guard skipped entirely.
func TestAnUnreadableBindingIsRefusedRatherThanSkipped(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		product product.Product
		seed    func(t *testing.T, st store.Store)
	}{
		{
			name:    "api token",
			config:  boundContext,
			product: product.Jira,
			seed: func(t *testing.T, st store.Store) {
				if err := st.Set(store.Key("acme", "jira", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:    "atlassian 3LO",
			config:  oauthBoundContext,
			product: product.Jira,
			seed: func(t *testing.T, st store.Store) {
				if err := st.Set(store.Key("acme", "jira", store.KindRefresh), "SUPERSECRETREFRESH"); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:    "bitbucket oauth",
			config:  bitbucketOAuthBoundContext,
			product: product.Bitbucket,
			seed: func(t *testing.T, st store.Store) {
				if err := st.Set(store.Key("acme", "bitbucket", store.KindRefresh), "SUPERSECRETREFRESH"); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeConfig(t, tc.config)
			t.Setenv("ATL_CONTEXT", "")
			t.Setenv("ATL_TOKEN", "")
			t.Setenv("ATL_STORE", "")
			inner := store.NewFake()
			tc.seed(t, inner)
			// The control: with a readable binding this very fixture
			// produces a usable credential, so the refusal below is the
			// binding's doing and not the fixture's.
			bindSite(t, inner, siteBindingKey("acme", loadConfigFile(t).Contexts["acme"], tc.product), "acme.atlassian.net")
			useStore(t, inner)
			if _, err := resolveTarget(flagCmd(t, ""), tc.product); err != nil {
				t.Fatalf("the readable fixture must work, otherwise this proves nothing: %v", err)
			}

			useStore(t, erroringOnBindings{Store: inner, err: errors.New("keyring is locked")})
			_, err := resolveTarget(flagCmd(t, ""), tc.product)
			if err == nil {
				t.Fatal("a binding that cannot be read must not be treated as one that matches")
			}
			if exitcode.From(err) != exitcode.Error {
				t.Fatalf("exit %d: an unreadable store is not an authentication verdict (spec §3.4)", exitcode.From(err))
			}
			if !strings.Contains(err.Error(), "keyring is locked") {
				t.Fatalf("the refusal must carry the store's own failure, got %q", err)
			}
		})
	}
}

const oauthBoundContext = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: user@example.com
    products:
      jira:
        credential_kind: atlassian-oauth
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
`

const bitbucketOAuthBoundContext = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: user@example.com
    bitbucket_workspace: ws
    products:
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`

// TestSiteBindingIgnoresOnlyCase pins the one normalisation
// siteBindingValue performs. Hostnames are case-insensitive, so a config
// that spells the site differently from the login that issued the
// credential must still work -- and dropping strings.ToLower turns that
// into a lockout nobody would connect to a "security" change. (The
// *absence* of every other normalisation is already pinned by the
// mismatch tests: a different port or spelling is a different site.)
func TestSiteBindingIgnoresOnlyCase(t *testing.T) {
	writeConfig(t, strings.Replace(boundContext, "site: acme.atlassian.net", "site: ACME.Atlassian.NET", 1))
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "jira", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
		t.Fatal(err)
	}
	// Recorded the way the login that issued it spelled the host.
	bindSite(t, fake, store.Key("acme", "jira", store.KindSiteBinding), "acme.atlassian.net")

	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err != nil {
		t.Fatalf("the same host in a different case is the same host: %v", err)
	}
}

// storeWithoutNotFound is a store that answers a missing key with an empty
// value instead of ErrNotFound. Not hypothetical hygiene: it is what a
// store someone has emptied looks like from here, and it is the reason
// noSiteBinding is a sentinel rather than "".
type storeWithoutNotFound struct {
	store.Store
}

func (s storeWithoutNotFound) Get(k string) (string, error) {
	v, err := s.Store.Get(k)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return v, err
}

// TestNoSiteBindingIsASentinelNotTheEmptyString pins what the constant's
// own comment claims: "issued for no site" and "no binding was ever
// recorded" have to stay distinguishable, because the second one is what a
// tampered store looks like. With noSiteBinding == "" the two collapse, and
// a store that hands back an empty value for a key it does not have
// silently vouches for every site-less context.
func TestNoSiteBindingIsASentinelNotTheEmptyString(t *testing.T) {
	writeConfig(t, bitbucketOnlyContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	inner := store.NewFake()
	if err := inner.Set(store.Key("acme", "bitbucket", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
		t.Fatal(err)
	}
	// The control: with the binding a real login writes, this context works.
	bindSite(t, inner, store.Key("acme", "bitbucket", store.KindSiteBinding), "")
	useStore(t, storeWithoutNotFound{Store: inner})
	if _, err := resolveTarget(flagCmd(t, ""), product.Bitbucket); err != nil {
		t.Fatalf("a Bitbucket-only context with its binding recorded must work: %v", err)
	}

	// And with nothing recorded, the same empty answer must not pass for
	// "issued for no site".
	if err := inner.Delete(store.Key("acme", "bitbucket", store.KindSiteBinding)); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTarget(flagCmd(t, ""), product.Bitbucket); err == nil {
		t.Fatal("an empty answer from a store that has no such key must not vouch for the credential")
	}
}
