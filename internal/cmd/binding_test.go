package cmd

import (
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
