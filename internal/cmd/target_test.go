package cmd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// writeConfig points os.UserConfigDir at a temporary directory and writes
// the given config file into it. No t.Parallel in this package (see
// api_test.go).
func writeConfig(t *testing.T, yaml string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	// os.UserConfigDir consults APPDATA on Windows; keep both aligned so the
	// test is not silently Linux-only.
	t.Setenv("APPDATA", dir)
	if err := os.MkdirAll(filepath.Join(dir, "atl"), 0o700); err != nil {
		t.Fatal(err)
	}
	if yaml == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "atl", "config.yml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
}

func flagCmd(t *testing.T, contextFlag string) *cobra.Command {
	t.Helper()
	c := &cobra.Command{Use: "api"}
	c.Flags().String("context", "", "")
	if contextFlag != "" {
		if err := c.Flags().Set("context", contextFlag); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

const twoContexts = `version: 1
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
      confluence:
        credential_kind: api-token
        token_base: gateway
  other:
    site: other.atlassian.net
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: site
`

func TestResolveTargetNoConfigIsAuthErrorNamingLogin(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	_, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if exitcode.From(err) != exitcode.Auth {
		t.Fatalf("exit %d, want 4: %v", exitcode.From(err), err)
	}
	if !strings.Contains(err.Error(), "atl login") {
		t.Fatalf("error must name the way out: %v", err)
	}
}

func TestResolveTargetContextPrecedenceIsFlagThenEnvThenCurrent(t *testing.T) {
	writeConfig(t, twoContexts)
	noProbe(t)
	t.Setenv("ATL_TOKEN", "tok-fixture")

	t.Setenv("ATL_CONTEXT", "")
	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	if target.ContextName != "acme" {
		t.Fatalf("current-context should win when nothing else is set, got %q", target.ContextName)
	}

	t.Setenv("ATL_CONTEXT", "other")
	target, err = resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	if target.ContextName != "other" {
		t.Fatalf("ATL_CONTEXT should beat current-context, got %q", target.ContextName)
	}

	target, err = resolveTarget(flagCmd(t, "acme"), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	if target.ContextName != "acme" {
		t.Fatalf("--context should beat ATL_CONTEXT, got %q", target.ContextName)
	}
}

func TestResolveTargetPerProductCredentialKindPicksTheBase(t *testing.T) {
	// One context, two products, two credential kinds — the case §4.2
	// exists for. Jira uses a classic token against the site, Confluence a
	// scoped token against the gateway; a per-context decision would give
	// both the same base.
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")

	jira, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	if jira.BaseURL != "https://acme.atlassian.net" {
		t.Fatalf("jira base = %q", jira.BaseURL)
	}
	conf, err := resolveTarget(flagCmd(t, ""), product.Confluence)
	if err != nil {
		t.Fatal(err)
	}
	if conf.BaseURL != "https://api.atlassian.com/ex/confluence/cid-1" {
		t.Fatalf("confluence base = %q", conf.BaseURL)
	}
}

func TestResolveTargetEnvSiteContradictingContextIsExit1(t *testing.T) {
	writeConfig(t, twoContexts)
	noProbe(t)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	t.Setenv("ATL_SITE", "somewhere-else.atlassian.net")
	_, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: %v", exitcode.From(err), err)
	}
	if !strings.Contains(err.Error(), "somewhere-else.atlassian.net") {
		t.Fatalf("the error must name both sites: %v", err)
	}
}

func TestResolveTargetUnknownContextIsExit1NotExit4(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	_, err := resolveTarget(flagCmd(t, "typo"), product.Jira)
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: a typo'd context name is a usage mistake, not a missing credential", exitcode.From(err))
	}
}

func TestResolveTargetProductSpecificTokenBeatsTheGenericOne(t *testing.T) {
	writeConfig(t, twoContexts)
	noProbe(t)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "generic-fixture")
	t.Setenv("ATL_JIRA_TOKEN", "jira-specific")
	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	req := newTestRequest(t)
	if err := target.Auth.Apply(req); err != nil {
		t.Fatal(err)
	}
	if got := decodeBasic(t, req.Header.Get("Authorization")); got != "me@example.com:jira-specific" {
		t.Fatalf("credential = %q, want the product-specific token", got)
	}
}

// TestResolveTargetScopedTokenContextResolvesToTheGateway is review N-1:
// the ordinary scoped-token context records a site *and* a cloud id. Reading
// "a site is set" as "classic token" sent every request to
// https://acme.atlassian.net, a base the token does not authenticate
// against. token_base is the only thing that may decide this.
func TestResolveTargetScopedTokenContextResolvesToTheGateway(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: gateway
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	noProbe(t)

	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	if target.BaseURL != "https://api.atlassian.com/ex/jira/cid-1" {
		t.Fatalf("base = %q, want the gateway: a site being configured must never decide this", target.BaseURL)
	}
}

// noProbe fails the test if the probe is reached. Every fixture that records
// token_base must answer without a network round trip.
func noProbe(t *testing.T) {
	t.Helper()
	prev := probeCredentialKind
	probeCredentialKind = func(context.Context, *http.Client, product.Product, string, string, auth.Authenticator) (product.CredentialKind, error) {
		t.Error("the probe must not run when token_base is recorded")
		return "", errNotLoggedIn{}
	}
	t.Cleanup(func() { probeCredentialKind = prev })
}

func TestResolveTargetMissingTokenBaseAsksTheProbeNotTheSite(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")

	called := 0
	prev := probeCredentialKind
	probeCredentialKind = func(_ context.Context, _ *http.Client, p product.Product, site, cloudID string, _ auth.Authenticator) (product.CredentialKind, error) {
		called++
		if site != "acme.atlassian.net" || cloudID != "cid-1" {
			t.Errorf("probe got site=%q cloudID=%q", site, cloudID)
		}
		return product.KindScopedToken, nil
	}
	t.Cleanup(func() { probeCredentialKind = prev })

	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	if called != 1 {
		t.Fatalf("probe called %d times, want 1", called)
	}
	if target.BaseURL != "https://api.atlassian.com/ex/jira/cid-1" {
		t.Fatalf("base = %q, want the probe's answer to decide", target.BaseURL)
	}
}

func TestResolveTargetUnknownTokenBaseIsAnError(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    products:
      jira:
        credential_kind: api-token
        token_base: somewhere
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	_, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1: an unrecognised token_base must not fall back to a guess", exitcode.From(err))
	}
}

func TestResolveTargetBitbucketNeedsNoTokenBaseAndIsNeverProbed(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    email: me@example.com
    bitbucket_workspace: acme-dev
    products:
      bitbucket:
        credential_kind: api-token
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	noProbe(t)

	target, err := resolveTarget(flagCmd(t, ""), product.Bitbucket)
	if err != nil {
		t.Fatal(err)
	}
	if target.BaseURL != "https://api.bitbucket.org" {
		t.Fatalf("base = %q", target.BaseURL)
	}
}

func TestResolveTargetUnknownCredentialKindIsAnError(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    email: me@example.com
    products:
      jira:
        credential_kind: magic
        token_base: site
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit %d, want 1", exitcode.From(err))
	}
}

func TestResolveTargetOAuthWithoutClientIDIsExit4(t *testing.T) {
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
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "tok-fixture")
	_, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err == nil {
		t.Fatal("an OAuth context must not be silently treated as an API token: ATL_TOKEN would be sent as Basic auth against an OAuth-only base")
	}
	// Bring-your-own-app: without a client id there is no way to refresh,
	// and the only way forward is a login (spec §2.1).
	if code := exitcode.From(err); code != exitcode.Auth {
		t.Fatalf("exit %d, want 4", code)
	}
	if !strings.Contains(err.Error(), "atl login --oauth") {
		t.Fatalf("the message must name the way out, got %q", err.Error())
	}
}

// TestResolveTargetBitbucketOAuthWithoutClientIDNamesTheRealFlagCombination
// is fix round 2's N-2 regression test. The message this pins used to say
// `atl login --oauth --bitbucket-workspace <workspace>` — that combination
// alone reaches runOAuthLogin (Atlassian 3LO), which then fails asking for
// --site, never the Bitbucket route at all (oauthTargetsBitbucketOnly
// dispatches on --product bitbucket, not on --bitbucket-workspace). This
// message lives in internal/cmd/oauth.go, a different file from the three
// I-2 originally corrected in internal/auth/oauth_bitbucket.go, which is
// how the same defect reappeared at a new site in fix round 1.
func TestResolveTargetBitbucketOAuthWithoutClientIDNamesTheRealFlagCombination(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    bitbucket_workspace: ws
    products:
      bitbucket:
        credential_kind: bitbucket-oauth
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	_, err := resolveTarget(flagCmd(t, ""), product.Bitbucket)
	if err == nil {
		t.Fatal("a Bitbucket OAuth context without a client id must fail")
	}
	if code := exitcode.From(err); code != exitcode.Auth {
		t.Fatalf("exit %d, want 4", code)
	}
	// Flags, not adjacency: --context now sits between them (final
	// review X-9).
	if !strings.Contains(err.Error(), "--oauth") || !strings.Contains(err.Error(), "--product bitbucket") {
		t.Fatalf("the message must name the real flag combination (--oauth --product bitbucket), got %q", err.Error())
	}
	if strings.Contains(err.Error(), "atl login --oauth --bitbucket-workspace") {
		t.Fatalf("the message must not point at --oauth --bitbucket-workspace alone: that reaches the Atlassian 3LO route, not Bitbucket's, got %q", err.Error())
	}
}

// TestAuthenticatorFor_APITokenWithCredentialExec_IsReachableAsBasic guards
// against Task 10's own warning: nine earlier tasks each shipped a piece of
// logic no login path could reach. Before this test, authenticatorFor
// never consulted ctx.CredentialExec at all, making auth.NewExec dead code
// no build could exercise. credential_kind stays api-token — the spec's
// corrected §4.3 reading is that credential_exec only swaps the token
// *source*, never the scheme — so the result must still be Basic auth with
// the context's email, exactly like a store-backed api-token context.
func TestAuthenticatorFor_APITokenWithCredentialExec_IsReachableAsBasic(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "cred.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'exec-token'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	// config.Path() must resolve to a real, owner-only file: the exec
	// authenticator's permission check (spec §4.3/§4.7) stats it before
	// ever running the command.
	writeConfig(t, "version: 1\ncontexts: {}\n")

	ctx := &config.Context{
		Site:           "acme.atlassian.net",
		Email:          "me@example.com",
		CredentialExec: &config.ExecSpec{Command: script},
		Products: map[string]*config.Product{
			"jira": {CredentialKind: "api-token"},
		},
	}

	a, err := authenticatorFor(flagCmd(t, ""), "acme", ctx, product.Jira)
	if err != nil {
		t.Fatalf("authenticatorFor: %v", err)
	}
	// Kind() reports the configured credential_kind, not "exec" — see C-1:
	// auth.Probe dispatches on Kind() to decide whether a credential is
	// probeable, and TestResolveTarget_APITokenWithCredentialExec_NoTokenBase_ReachesProbe
	// below is the end-to-end regression test for the failure this caused.
	if got := a.Kind(); got != "api-token" {
		t.Fatalf("Kind() = %q, want %q", got, "api-token")
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("me@example.com:exec-token"))
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
}

// TestAuthenticatorFor_APITokenWithCredentialExec_NoEmailIsExit4 is I-3's
// regression test: the exec arm used to return before the store-backed
// arm's ctx.Email == "" check ever ran, so a context with credential_exec
// but no email built an authenticator that would have sent
// "Basic base64(\":token\")" — a request failing opaquely at the server —
// instead of atl saying what configuration is missing.
func TestAuthenticatorFor_APITokenWithCredentialExec_NoEmailIsExit4(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "cred.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'exec-token'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, "version: 1\ncontexts: {}\n")

	ctx := &config.Context{
		Site:           "acme.atlassian.net",
		CredentialExec: &config.ExecSpec{Command: script},
		Products: map[string]*config.Product{
			"jira": {CredentialKind: "api-token"},
		},
	}

	_, err := authenticatorFor(flagCmd(t, ""), "acme", ctx, product.Jira)
	if err == nil {
		t.Fatal("authenticatorFor succeeded without an email, want an error naming what's missing")
	}
	if code := exitcode.From(err); code != exitcode.Auth {
		t.Fatalf("exit %d, want %d (Auth)", code, exitcode.Auth)
	}
	if !strings.Contains(err.Error(), "email") {
		t.Fatalf("message must name the missing email, got %q", err.Error())
	}
}

// TestAuthenticatorFor_OAuthWithCredentialExec_UsesBearer_NoTokenEndpointCalls
// pins the other half of the corrected §4.3 reading: credential_kind
// atlassian-oauth plus credential_exec sources a bearer *access* token from
// the command, not a refresh grant. There is nothing to rotate and nothing
// to refresh, so this must bypass newAtlassianOAuth — and with it the §4.4
// store and the §4.6 cross-process lock — entirely: the token endpoint
// must see zero calls.
func TestAuthenticatorFor_OAuthWithCredentialExec_UsesBearer_NoTokenEndpointCalls(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "cred.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'access-from-vault'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, "version: 1\ncontexts: {}\n")

	var tokenEndpointCalls atomic.Int64
	fakeTokenEndpoint(t, &tokenEndpointCalls)

	ctx := &config.Context{
		Site:           "acme.atlassian.net",
		CredentialExec: &config.ExecSpec{Command: script},
		Products: map[string]*config.Product{
			"jira": {
				CredentialKind: "atlassian-oauth",
				OAuth:          &config.OAuthSpec{ClientID: "client-1"},
			},
		},
	}

	a, err := authenticatorFor(flagCmd(t, ""), "acme", ctx, product.Jira)
	if err != nil {
		t.Fatalf("authenticatorFor: %v", err)
	}
	if got := a.Kind(); got != "atlassian-oauth" {
		t.Fatalf("Kind() = %q, want %q", got, "atlassian-oauth")
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got, want := req.Header.Get("Authorization"), "Bearer access-from-vault"; got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
	if n := tokenEndpointCalls.Load(); n != 0 {
		t.Fatalf("token endpoint was called %d times, want 0: an exec-sourced OAuth credential must never rotate or refresh", n)
	}
}

// TestAuthenticatorFor_BitbucketOAuth_IsReachable is fix round 1's C-1
// regression test: before this round, authenticatorFor's kindBitbucketOAuth
// arm unconditionally returned "this build cannot apply yet" — a
// credential_kind that config.go's own validator accepted, and every
// `atl bitbucket` command using it failed with exit 1 no matter what was
// stored. This proves a bitbucket-oauth context now yields a real Bearer
// header instead of that error.
func TestAuthenticatorFor_BitbucketOAuth_IsReachable(t *testing.T) {
	// The context has to actually exist in config.yml, not just in the
	// in-memory *config.Context passed to authenticatorFor: the real
	// rotation path calls configOAuthState.Record, which loads the config
	// file itself to write the new expiry back (spec §4.4) and errors if
	// the context named is not there — resolveTarget's normal path always
	// satisfies that because it loads ctx from the same file first.
	writeConfig(t, bitbucketOAuthConfig)
	var calls atomic.Int64
	fakeBitbucketTokenEndpoint(t, &calls)
	st := useFakeStore(t)

	ctx := &config.Context{
		BitbucketWorkspace: "ws",
		Store:              "insecure",
		Products: map[string]*config.Product{
			"bitbucket": {
				CredentialKind: "bitbucket-oauth",
				OAuth:          &config.OAuthSpec{ClientID: "bb-client-1"},
			},
		},
	}
	keyFP := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", keyFP, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(store.OAuthKey("acme", keyFP, store.KindClientSecret), "s3cr3t-fixture"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, st, store.OAuthKey("acme", keyFP, store.KindSiteBinding), ctx.Site)

	a, err := authenticatorFor(flagCmd(t, ""), "acme", ctx, product.Bitbucket)
	if err != nil {
		t.Fatalf("authenticatorFor: %v, want a reachable Bitbucket OAuth authenticator", err)
	}
	if got := a.Kind(); got != "bitbucket-oauth" {
		t.Fatalf("Kind() = %q, want %q", got, "bitbucket-oauth")
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.bitbucket.org/2.0/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got, want := req.Header.Get("Authorization"), "Bearer bb-access-1"; got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
}

// TestAuthenticatorFor_BitbucketOAuthForNonBitbucketProductIsAnError checks
// the symmetric guard newBitbucketOAuth adds to match newAtlassianOAuth's
// rejection of Bitbucket: credential_kind bitbucket-oauth configured on any
// product other than bitbucket cannot work (Bitbucket OAuth only ever
// authenticates bitbucket) and must fail loudly rather than silently
// building an authenticator that signs requests for the wrong API.
func TestAuthenticatorFor_BitbucketOAuthForNonBitbucketProductIsAnError(t *testing.T) {
	writeConfig(t, "version: 1\ncontexts: {}\n")
	ctx := &config.Context{
		Site: "acme.atlassian.net",
		Products: map[string]*config.Product{
			"jira": {
				CredentialKind: "bitbucket-oauth",
				OAuth:          &config.OAuthSpec{ClientID: "bb-client-1"},
			},
		},
	}
	_, err := authenticatorFor(flagCmd(t, ""), "acme", ctx, product.Jira)
	if err == nil {
		t.Fatal("bitbucket-oauth on a non-bitbucket product must be rejected")
	}
	if code := exitcode.From(err); code != exitcode.Error {
		t.Fatalf("exit %d, want 1", code)
	}
}

// TestBitbucketOAuthTokenEndpointDoesNotAcceptTheContextsAtlassianSite is
// fix round 2's N-4 regression test. newBitbucketOAuth's Client and
// Allowlist used to fall back to transport.Allowlist{SiteHost: cc.Site}
// when no test override was set — a leftover from copying
// newAtlassianOAuth, where it is correct because Atlassian 3LO's exchange
// never carries an Authorization header for the transport-level check to
// even look at. cc.Site names an *Atlassian* site and is meaningless to
// Bitbucket's own token endpoint, which is always bitbucket.org; the
// fallback is now the bare transport.Allowlist{} both here and in
// runBitbucketOAuthLogin's client (login_oauth.go), so a Bitbucket
// exchange's allowlist decision no longer depends on what unrelated
// Atlassian site the context happens to have configured.
//
// go.jira.acme.com — the exact custom-domain example
// internal/transport/allowlist.go documents — is used as cc.Site here
// specifically because it does *not* also match the generic *.atlassian.net
// suffix rule every transport.Allowlist already allows regardless of
// SiteHost; a plain acme.atlassian.net would pass either way and prove
// nothing.
func TestBitbucketOAuthTokenEndpointDoesNotAcceptTheContextsAtlassianSite(t *testing.T) {
	writeConfig(t, "version: 1\ncontexts: {}\n")
	old := bitbucketOAuthTokenURL
	bitbucketOAuthTokenURL = "https://go.jira.acme.com/token"
	t.Cleanup(func() { bitbucketOAuthTokenURL = old })
	st := useFakeStore(t)

	ctx := &config.Context{
		Site: "go.jira.acme.com",
		Products: map[string]*config.Product{
			"bitbucket": {
				CredentialKind: "bitbucket-oauth",
				OAuth:          &config.OAuthSpec{ClientID: "bb-client-1"},
			},
		},
	}
	fp := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", fp, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(store.OAuthKey("acme", fp, store.KindClientSecret), "s3cr3t-fixture"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, st, store.OAuthKey("acme", fp, store.KindSiteBinding), ctx.Site)

	a, err := authenticatorFor(flagCmd(t, ""), "acme", ctx, product.Bitbucket)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.bitbucket.org/2.0/user", nil)
	applyErr := a.Apply(req)
	if applyErr == nil {
		t.Fatal("a Bitbucket OAuth token endpoint under the context's own Atlassian site must not be accepted just because cc.Site names it")
	}
	if !strings.Contains(applyErr.Error(), "allowlist") {
		t.Fatalf("got %q, want an allowlist rejection", applyErr.Error())
	}
}

// TestResolveTarget_APITokenWithCredentialExec_WithTokenBase_Succeeds is
// C-1's resolveTarget-level regression test for the case where token_base
// was already recorded (e.g. by a previous `atl login`): baseKind returns
// straight from the switch on TokenBase and never reaches the probe, so
// this exercises the api-token+credential_exec path end to end without
// needing a fake probe at all.
func TestResolveTarget_APITokenWithCredentialExec_WithTokenBase_Succeeds(t *testing.T) {
	scriptDir := t.TempDir()
	script := filepath.Join(scriptDir, "cred.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'vault-token'\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	writeConfig(t, fmt.Sprintf(`version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    credential_exec:
      command: %s
    products:
      jira:
        credential_kind: api-token
        token_base: site
`, script))
	t.Setenv("ATL_CONTEXT", "")

	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatalf("resolveTarget: %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Auth.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("me@example.com:vault-token"))
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
}

// TestResolveTarget_APITokenWithCredentialExec_NoTokenBase_ReachesProbe is
// C-1's other resolveTarget-level regression test: the spec's own §4.2
// flagship example is a *hand-written* Vault config, which by construction
// has no recorded token_base (nothing ever ran `atl login` to record the
// probe's answer). That must still reach the probe, exactly like a
// store-backed api-token context with no token_base does — before Kind()
// and Source() were split, the exec authenticator's Kind() always returned
// "exec", and auth.Probe rejected it outright, so this exact context could
// never complete a single request. probeCredentialKind is substituted
// (the same seam TestResolveTargetMissingTokenBaseAsksTheProbeNotTheSite
// uses) so this test does not need real TLS to exercise the real
// auth.Probe — that is what TestProbeAcceptsExecSourcedAPIToken in
// probe_test.go does — but the substitute reasserts the exact contract
// auth.Probe enforces (Kind() must be "api-token"), so a regression here
// is still caught here, at the point where resolveTarget's own plumbing
// decides what reaches the probe.
func TestResolveTarget_APITokenWithCredentialExec_NoTokenBase_ReachesProbe(t *testing.T) {
	scriptDir := t.TempDir()
	script := filepath.Join(scriptDir, "cred.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'vault-token'\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	writeConfig(t, fmt.Sprintf(`version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    credential_exec:
      command: %s
    products:
      jira:
        credential_kind: api-token
`, script))
	t.Setenv("ATL_CONTEXT", "")

	called := 0
	prev := probeCredentialKind
	probeCredentialKind = func(_ context.Context, _ *http.Client, p product.Product, site, cloudID string, a auth.Authenticator) (product.CredentialKind, error) {
		called++
		if got := a.Kind(); got != "api-token" {
			t.Errorf("probe received an authenticator with Kind() = %q, want %q — this is exactly the bug that made the spec's Vault example unable to complete a request", got, "api-token")
		}
		return product.KindClassicToken, nil
	}
	t.Cleanup(func() { probeCredentialKind = prev })

	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatalf("resolveTarget: %v", err)
	}
	if called != 1 {
		t.Fatalf("probe called %d times, want 1", called)
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Auth.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("me@example.com:vault-token"))
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
}

// TestAuthenticatorFor_UnknownCredentialKindExecIsRejected guards the
// spec correction: "exec" is a token source (credential_exec), not a
// fourth credential_kind value. A config that still names it that way must
// get a clear, actionable rejection, not be silently accepted as if it
// selected a scheme.
func TestAuthenticatorFor_UnknownCredentialKindExecIsRejected(t *testing.T) {
	writeConfig(t, "version: 1\ncontexts: {}\n")

	ctx := &config.Context{
		Site:  "acme.atlassian.net",
		Email: "me@example.com",
		Products: map[string]*config.Product{
			"jira": {CredentialKind: "exec"},
		},
	}

	_, err := authenticatorFor(flagCmd(t, ""), "acme", ctx, product.Jira)
	if err == nil {
		t.Fatal("authenticatorFor succeeded with credential_kind \"exec\", want a rejection")
	}
	if code := exitcode.From(err); code != exitcode.Error {
		t.Fatalf("exit %d, want %d (Error)", code, exitcode.Error)
	}
	if !strings.Contains(err.Error(), "api-token") || !strings.Contains(err.Error(), "atlassian-oauth") {
		t.Fatalf("message must point at the correct shape (credential_kind + credential_exec), got %q", err.Error())
	}
}

// getFailingStore fails every Get with an error that is not
// store.ErrNotFound — a locked keyring, a D-Bus outage, a corrupt file.
// Set and the rest pass through, so the credential is genuinely there and
// only the read is broken.
type getFailingStore struct {
	store.Store
	err error
}

func (g *getFailingStore) Get(k string) (string, error) {
	if strings.HasSuffix(k, ":"+string(store.KindRefresh)) {
		return "", g.err
	}
	return g.Store.Get(k)
}

// TestTokenFromStoreKeepsAbsentAndUnreadableApart pins final review X-3.
// tokenFromStore used to drop the store's error entirely and report every
// failure as "no credential stored: run atl login" at exit 4. That is the
// mistake atlassianOAuth.mustGet and bitbucketOAuth.mustGet each carry a
// doc comment against ("this is a store failure, not a missing credential
// — do not assume you are logged out"), and it is destructive here in a
// way it is nowhere else: logging in again overwrites a credential that
// was only unreadable.
func TestTokenFromStoreKeepsAbsentAndUnreadableApart(t *testing.T) {
	writeConfig(t, twoContexts)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_JIRA_TOKEN", "")

	inner := store.NewFake()
	seed(t, inner, "acme", "jira")
	broken := &getFailingStore{Store: inner, err: errors.New("the keyring is locked")}
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return broken, nil }
	t.Cleanup(func() { openStore = prev })

	cfg := loadConfigFile(t)
	_, err := tokenFromStore(flagCmd(t, "acme"), "acme", cfg.Contexts["acme"], product.Jira, bindingRequired)
	if err == nil {
		t.Fatal("an unreadable store must not look like a successful read")
	}
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit %d, want 1: an unreadable store is not an authentication verdict (%v)", got, err)
	}
	if strings.Contains(err.Error(), "no jira credential stored") {
		t.Fatalf("an unreadable store must not be reported as an absent credential: %v", err)
	}
	if !strings.Contains(err.Error(), "the keyring is locked") {
		t.Fatalf("the store's own error must survive so the user can act on it: %v", err)
	}

	// The genuinely absent credential keeps its exit 4 and its advice.
	empty := store.NewFake()
	openStore = func(store.Selection) (store.Store, error) { return empty, nil }
	_, err = tokenFromStore(flagCmd(t, "acme"), "acme", cfg.Contexts["acme"], product.Jira, bindingRequired)
	if got := exitcode.From(err); got != exitcode.Auth {
		t.Fatalf("exit %d, want 4 for a genuinely missing credential: %v", got, err)
	}
}

// loadConfigFile reads back the config writeConfig just wrote.
func loadConfigFile(t *testing.T) *config.File {
	t.Helper()
	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
