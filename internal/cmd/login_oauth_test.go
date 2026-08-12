package cmd

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// freePort returns a port nothing is listening on. The OAuth redirect URI
// has to be a fixed, pre-registered address in real life, so the flow
// cannot pick an ephemeral port itself; a test can.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
}

// fakeBrowser stands in for the user's browser: it reads the authorize URL
// atl produced and calls the redirect back, exactly as Atlassian would
// after the consent screen. query decides what comes back — a code, an
// error, or a wrong state.
func fakeBrowser(t *testing.T, query func(authURL *url.URL) url.Values) {
	t.Helper()
	old := browserOpener
	browserOpener = func(raw string) error {
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		redirect, err := url.Parse(u.Query().Get("redirect_uri"))
		if err != nil {
			return err
		}
		redirect.RawQuery = query(u).Encode()
		go func() {
			// A real browser is a separate process; so is this.
			resp, err := http.Get(redirect.String())
			if err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	t.Cleanup(func() { browserOpener = old })
}

func loginCmd(t *testing.T, stdin string, args ...string) (*cobra.Command, *strings.Builder, *strings.Builder) {
	t.Helper()
	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	RegisterStoreFlags(root.PersistentFlags())
	root.AddCommand(NewLoginCommand())
	var out, errBuf strings.Builder
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(append([]string{"login"}, args...))
	return root, &out, &errBuf
}

func oauthLoginArgs(t *testing.T, port string) []string {
	t.Helper()
	return []string{
		"--oauth",
		"--context", "acme",
		"--site", "acme.atlassian.net",
		"--cloud-id", "cid-1",
		"--client-id", "client-1",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:" + port + "/callback",
	}
}

func setupOAuthLogin(t *testing.T) (calls *atomic.Int64, port string) {
	t.Helper()
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "insecure")
	t.Setenv("ATL_STORE_FILE", filepath.Join(configDir(t), "credentials.json"))
	calls = &atomic.Int64{}
	fakeTokenEndpoint(t, calls)
	return calls, freePort(t)
}

// TestOAuthLoginWritesWhatItLearned pins spec §3.5's promise that a login
// records enough for later runs to neither probe nor exchange again: the
// client id, the scopes, the access token expiry and the rotation time in
// the config, and all three secrets in the store.
func TestOAuthLoginWritesWhatItLearned(t *testing.T) {
	_, port := setupOAuthLogin(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, out, _ := loginCmd(t, "s3cr3t-fixture", oauthLoginArgs(t, port)...)
	if err := root.Execute(); err != nil {
		t.Fatalf("oauth login: %v", err)
	}

	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cc := cfg.Contexts["acme"]
	if cc == nil {
		t.Fatalf("no context was written to %s", path)
	}
	for _, p := range []string{"jira", "confluence"} {
		pc := cc.Products[p]
		if pc == nil {
			t.Fatalf("%s was not configured", p)
		}
		if pc.CredentialKind != kindAtlassianOAuth {
			t.Fatalf("%s credential_kind = %q", p, pc.CredentialKind)
		}
		if pc.OAuth == nil || pc.OAuth.ClientID != "client-1" {
			t.Fatalf("%s did not record the client id: %+v", p, pc.OAuth)
		}
		if !strings.Contains(strings.Join(pc.OAuth.Scopes, " "), "offline_access") {
			t.Fatalf("%s scopes %v must include offline_access, or no refresh token is ever issued", p, pc.OAuth.Scopes)
		}
		if pc.AccessTokenExpiresAt == nil {
			t.Fatalf("%s did not record the access token expiry, so the next invocation would rotate needlessly", p)
		}
		if pc.LastRotationAt == nil {
			t.Fatalf("%s did not record the rotation time, which is the only date §3.5 can honestly report", p)
		}
		if pc.TokenBase != "" {
			t.Fatalf("%s recorded token_base %q; 3LO is gateway-only and the probe does not apply", p, pc.TokenBase)
		}
	}
	if cfg.CurrentContext != "acme" {
		t.Fatalf("current-context = %q", cfg.CurrentContext)
	}

	st := openInsecureStore(t)
	for _, kind := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		if _, err := st.Get(store.OAuthKey("acme", store.Fingerprint("client-1"), kind)); err != nil {
			t.Fatalf("%s was not stored: %v", kind, err)
		}
	}
	if got, _ := st.Get(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindClientSecret)); got != "s3cr3t-fixture" {
		t.Fatalf("the client secret must be stored so non-interactive refreshes work (spec §4.4), got %q", got)
	}
	if !strings.Contains(out.String(), "lapses") {
		t.Fatalf("the summary must name the computed lapse date, got %q", out.String())
	}
	// A secret must never appear in the output.
	if strings.Contains(out.String(), "s3cr3t-fixture") {
		t.Fatalf("the client secret leaked into stdout: %q", out.String())
	}
}

// TestOAuthLoginAuthorizeURLCarriesTheAtlassianAudience is fix round 2's
// N-3 regression test. authorizeInBrowser (login_oauth.go) was refactored
// in fix round 1 to take a buildAuthURL(state) callback instead of
// building the Atlassian URL itself, so the loopback listener could be
// shared with the Bitbucket login. That refactor made runOAuthLogin's
// authorize-URL construction (login_oauth.go:127-129) an untested seam:
// nothing had asserted the callback it passes is actually
// auth.AuthorizeURL and not, say, auth.BuildBitbucketAuthorizeURL — a swap
// that builds and compiles cleanly (both have the signature
// func(string,string,[]string,string,string)string) and drops the
// audience=api.atlassian.com parameter 3LO's token exchange needs to be
// valid against the gateway, breaking the whole provider with a green
// suite. fakeBrowser already receives the real, fully-built authorize URL
// atl produced; this only had to look at it.
func TestOAuthLoginAuthorizeURLCarriesTheAtlassianAudience(t *testing.T) {
	_, port := setupOAuthLogin(t)
	var gotAudience string
	fakeBrowser(t, func(u *url.URL) url.Values {
		gotAudience = u.Query().Get("audience")
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, _, _ := loginCmd(t, "s3cr3t-fixture", oauthLoginArgs(t, port)...)
	if err := root.Execute(); err != nil {
		t.Fatalf("oauth login: %v", err)
	}
	if gotAudience != "api.atlassian.com" {
		t.Fatalf("the Atlassian 3LO authorize URL's audience parameter = %q, want %q: a token exchanged without it is not valid against the gateway", gotAudience, "api.atlassian.com")
	}
}

func TestOAuthLoginDeclinedIsExit2AndStoresNothing(t *testing.T) {
	_, port := setupOAuthLogin(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"error": {"access_denied"}, "state": {u.Query().Get("state")}}
	})

	root, _, _ := loginCmd(t, "s3cr3t-fixture", oauthLoginArgs(t, port)...)
	err := root.Execute()
	if err == nil {
		t.Fatal("a declined consent screen must fail the login")
	}
	if code := exitcode.From(err); code != exitcode.Cancel {
		t.Fatalf("exit %d, want 2 (the user said no, spec §3.4)", code)
	}
	assertNothingStored(t)
}

func TestOAuthLoginWrongStateIsRejected(t *testing.T) {
	calls, port := setupOAuthLogin(t)
	fakeBrowser(t, func(*url.URL) url.Values {
		return url.Values{"code": {"planted"}, "state": {"not-the-state-atl-sent"}}
	})

	root, _, _ := loginCmd(t, "s3cr3t-fixture", oauthLoginArgs(t, port)...)
	err := root.Execute()
	if code := exitcode.From(err); code != exitcode.Error {
		t.Fatalf("exit %d, want 1: a planted redirect is not the user cancelling", code)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("%d token exchanges happened, want 0: a code atl did not ask for must never be redeemed", n)
	}
	if err == nil {
		t.Fatal("a redirect with a foreign state must not be accepted: any local page that guesses the port could otherwise plant a code")
	}
	if !strings.Contains(err.Error(), "state") {
		t.Fatalf("the message must say what was wrong, got %q", err.Error())
	}
	assertNothingStored(t)
}

// A token endpoint that returns no refresh token means the app was not
// authorised for offline_access. Accepting that would produce a context
// that works for an hour and then cannot be refreshed at all.
func TestOAuthLoginWithoutRefreshTokenFailsLoudly(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "insecure")
	t.Setenv("ATL_STORE_FILE", filepath.Join(configDir(t), "credentials.json"))

	srv := newStubTokenServer(t, `{"access_token":"a","expires_in":3600,"token_type":"Bearer","scope":"read:jira-work"}`)
	oldURL, oldHosts := oauthTokenURL, oauthTokenHosts
	oauthTokenURL = srv + "/token"
	oauthTokenHosts = transport.Allowlist{SiteHost: "127.0.0.1"}
	t.Cleanup(func() { oauthTokenURL, oauthTokenHosts = oldURL, oldHosts })

	port := freePort(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})
	root, _, _ := loginCmd(t, "s3cr3t-fixture", oauthLoginArgs(t, port)...)
	err := root.Execute()
	if err == nil {
		t.Fatal("a login without a refresh token must fail")
	}
	if !strings.Contains(err.Error(), "offline_access") {
		t.Fatalf("the message must name the missing scope, got %q", err.Error())
	}
	assertNothingStored(t)
}

// TestOAuthLoginRefusesMixedBitbucketAndAtlassianProducts is fix round 1's
// updated form of what used to be TestOAuthLoginRefusesBitbucket: `atl
// login --oauth --product bitbucket` used to always mean Atlassian 3LO,
// which does not authenticate against Bitbucket at all, so the whole
// combination was rejected. Since C-1 wired a real Bitbucket OAuth route
// (runBitbucketOAuthLogin, dispatched by oauthTargetsBitbucketOnly), a pure
// `--product bitbucket` request now succeeds via that route instead — see
// TestBitbucketOAuthLoginWritesWhatItLearned below. What must still be
// rejected is a *mixed* request: one --oauth invocation cannot mean both
// OAuth systems (spec §2.1) at once, so Bitbucket combined with an
// Atlassian product still falls through to the Atlassian 3LO path and is
// refused there by oauthProducts.
func TestOAuthLoginRefusesMixedBitbucketAndAtlassianProducts(t *testing.T) {
	_, port := setupOAuthLogin(t)
	args := append(oauthLoginArgs(t, port), "--product", "jira", "--product", "bitbucket")
	root, _, _ := loginCmd(t, "s3cr3t-fixture", args...)
	err := root.Execute()
	if err == nil {
		t.Fatal("3LO does not authenticate against Bitbucket and the login must say so rather than storing something useless")
	}
	if !strings.Contains(err.Error(), "Bitbucket") {
		t.Fatalf("got %q", err.Error())
	}
}

// bitbucketOAuthLoginArgs mirrors oauthLoginArgs for the Bitbucket route:
// no --site or --cloud-id (Bitbucket OAuth needs neither), and
// --bitbucket-workspace instead, matching the flag the error messages in
// oauth_bitbucket.go actually point at (fix round 1, I-2).
func bitbucketOAuthLoginArgs(t *testing.T, port string) []string {
	t.Helper()
	return []string{
		"--oauth",
		"--context", "acme",
		"--product", "bitbucket",
		"--bitbucket-workspace", "ws",
		"--client-id", "bb-client-1",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:" + port + "/callback",
	}
}

func setupBitbucketOAuthLogin(t *testing.T) (calls *atomic.Int64, port string) {
	t.Helper()
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "insecure")
	t.Setenv("ATL_STORE_FILE", filepath.Join(configDir(t), "credentials.json"))
	calls = &atomic.Int64{}
	fakeBitbucketTokenEndpoint(t, calls)
	return calls, freePort(t)
}

// TestBitbucketOAuthLoginWritesWhatItLearned is C-1's end-to-end proof that
// `atl login --oauth --product bitbucket` — the exact flag combination the
// error messages in oauth_bitbucket.go now point at (fix round 1, I-2) —
// reaches a real, working Bitbucket OAuth login rather than the Atlassian
// 3LO flow (which would reject Bitbucket outright) or a hang waiting on a
// redirect nothing sends. Without the dispatch fix in runLogin, this exact
// invocation used to reach runOAuthLogin's browser flow against
// auth.atlassian.com endpoints that were never faked for Bitbucket here,
// and hung until browserFlowTimeout.
func TestBitbucketOAuthLoginWritesWhatItLearned(t *testing.T) {
	_, port := setupBitbucketOAuthLogin(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, out, _ := loginCmd(t, "s3cr3t-fixture", bitbucketOAuthLoginArgs(t, port)...)
	if err := root.Execute(); err != nil {
		t.Fatalf("bitbucket oauth login: %v", err)
	}

	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cc := cfg.Contexts["acme"]
	if cc == nil {
		t.Fatal("context acme was not created")
	}
	if cc.BitbucketWorkspace != "ws" {
		t.Fatalf("bitbucket_workspace = %q, want ws", cc.BitbucketWorkspace)
	}
	pc := cc.Products["bitbucket"]
	if pc == nil || pc.CredentialKind != kindBitbucketOAuth {
		t.Fatalf("products.bitbucket.credential_kind = %+v, want %q", pc, kindBitbucketOAuth)
	}
	if pc.OAuth == nil || pc.OAuth.ClientID != "bb-client-1" {
		t.Fatalf("OAuth client id not recorded: %+v", pc.OAuth)
	}
	if pc.AccessTokenExpiresAt == nil {
		t.Fatal("the access token expiry must be recorded, or every later invocation rotates again")
	}
	if pc.LastRotationAt == nil {
		t.Fatal("the rotation time must be recorded")
	}

	st, err := store.Open(store.Selection{Mode: "insecure", Path: filepath.Join(configDir(t), "credentials.json")})
	if err != nil {
		t.Fatal(err)
	}
	fp := store.Fingerprint("bb-client-1")
	if got, _ := st.Get(store.OAuthKey("acme", fp, store.KindRefresh)); got != "bb-refresh-1" {
		t.Fatalf("refresh token = %q", got)
	}
	if got, _ := st.Get(store.OAuthKey("acme", fp, store.KindClientSecret)); got != "s3cr3t-fixture" {
		t.Fatalf("client secret = %q", got)
	}
	if !strings.Contains(out.String(), "Bitbucket OAuth") {
		t.Fatalf("stdout must confirm the Bitbucket route was used, got %q", out.String())
	}
}

// backtickedCommands returns every `…`-quoted command in s, so a test can
// run the advice a message prints instead of matching its wording.
func backtickedCommands(s string) []string {
	var out []string
	parts := strings.Split(s, "`")
	for i := 1; i < len(parts); i += 2 {
		out = append(out, parts[i])
	}
	return out
}

// TestBitbucketOAuthLoginWithoutWorkspacePrintsCommandsThatWork pins the
// two commands runBitbucketOAuthLogin offers when no workspace was given.
// Both were wrong before fix round 4 and neither was covered:
//
//   - `atl login --renew --bitbucket-workspace <workspace>` omitted
//     --product bitbucket, so on a context that also serves Jira over
//     Atlassian 3LO (spec line 424) it takes the Atlassian route, which
//     never writes bitbucket_workspace — the flag would be read by nobody.
//   - `atl context set <context> bitbucket_workspace <workspace>` names a
//     subcommand that does not exist; `atl context` has no `set`.
//
// The test executes the printed config command rather than comparing its
// text, so it fails on any command atl cannot actually run.
func TestBitbucketOAuthLoginWithoutWorkspacePrintsCommandsThatWork(t *testing.T) {
	_, port := setupBitbucketOAuthLogin(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, out, _ := loginCmd(t, "s3cr3t-fixture",
		"--oauth", "--context", "acme", "--product", "bitbucket",
		"--client-id", "bb-client-1", "--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	if err := root.Execute(); err != nil {
		t.Fatalf("bitbucket oauth login: %v", err)
	}
	if !strings.Contains(out.String(), "No Bitbucket workspace recorded") {
		t.Fatalf("a login without a workspace must say so, got %q", out.String())
	}

	// The alternative is picked structurally, not by the subcommand name:
	// naming it here would let the message go back to a command atl does
	// not have while this test still passed.
	var renewCmd, configCmd string
	for _, c := range backtickedCommands(out.String()) {
		fields := strings.Fields(c)
		switch {
		case strings.HasPrefix(c, "atl login "):
			renewCmd = c
		case len(fields) >= 3 && fields[0] == "atl":
			configCmd = c
		}
	}
	if renewCmd == "" || configCmd == "" {
		t.Fatalf("both ways to record the workspace must be offered, got %q", out.String())
	}
	// The renew half has to select the Bitbucket route explicitly; that it
	// then reaches runBitbucketOAuthLogin on a mixed context is pinned by
	// TestLoginRenewProductBitbucketOnAMixedContextTakesBitbucketOAuthRoute.
	if !strings.Contains(renewCmd, "--product bitbucket") {
		t.Fatalf("the --renew advice must select the Bitbucket route, got %q", renewCmd)
	}
	if !strings.Contains(renewCmd, "--context acme") {
		t.Fatalf("the --renew advice must name the context it is about, got %q", renewCmd)
	}

	// Run the config half exactly as printed, with the placeholder filled
	// in. A command atl does not have fails here.
	args := strings.Fields(strings.Replace(configCmd, "<workspace>", "ws", 1))
	if args[0] != "atl" {
		t.Fatalf("advice %q does not start with atl", configCmd)
	}
	cfgRoot := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	cfgRoot.PersistentFlags().String("context", "", "")
	cfgRoot.PersistentFlags().Bool("json", false, "")
	RegisterStoreFlags(cfgRoot.PersistentFlags())
	cfgRoot.AddCommand(NewConfigCommand(), NewContextCommand())
	var cfgOut strings.Builder
	cfgRoot.SetOut(&cfgOut)
	cfgRoot.SetErr(&cfgOut)
	cfgRoot.SetArgs(args[1:])
	if err := cfgRoot.Execute(); err != nil {
		t.Fatalf("the printed command %q does not work: %v (%s)", configCmd, err, cfgOut.String())
	}

	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Contexts["acme"].BitbucketWorkspace; got != "ws" {
		t.Fatalf("bitbucket_workspace = %q after running the printed command, want ws", got)
	}
}

// TestLoginRenewKeepsABitbucketOAuthContextOnTheBitbucketPath is
// TestLoginRenewKeepsAnOAuthContextOnTheOAuthPath's Bitbucket counterpart:
// `atl login --renew` on an existing bitbucket-oauth context must stay on
// the Bitbucket route (contextUsesBitbucketOAuth) without --oauth or
// --product bitbucket repeated. If it fell through to the API-token path
// it would ask for a token and quietly turn a working Bitbucket OAuth
// context into a broken Basic-auth one; if it fell through to
// runOAuthLogin (Atlassian 3LO) it would be refused outright, since 3LO
// does not authenticate against Bitbucket at all.
func TestLoginRenewKeepsABitbucketOAuthContextOnTheBitbucketPath(t *testing.T) {
	_, port := setupBitbucketOAuthLogin(t)
	writeConfigInPlace(t, `version: 1
current-context: acme
contexts:
  acme:
    bitbucket_workspace: ws
    store: insecure
    products:
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, out, _ := loginCmd(t, "s3cr3t-fixture", "--renew", "--context", "acme", "--client-secret-stdin", "--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	if err := root.Execute(); err != nil {
		t.Fatalf("--renew: %v", err)
	}
	if !strings.Contains(out.String(), "Bitbucket OAuth") {
		t.Fatalf("--renew must have taken the Bitbucket route, got stdout %q", out.String())
	}

	st, err := store.Open(store.Selection{Mode: "insecure", Path: filepath.Join(configDir(t), "credentials.json")})
	if err != nil {
		t.Fatal(err)
	}
	fp := store.Fingerprint("bb-client-1")
	if got, _ := st.Get(store.OAuthKey("acme", fp, store.KindRefresh)); got != "bb-refresh-1" {
		t.Fatalf("refresh token = %q, want the rotated grant from the renewed Bitbucket login", got)
	}
}

// `atl login --renew` on an OAuth context must stay an OAuth login. If it
// fell through to the API-token path it would ask for a token, store it
// under the same keys, and quietly turn a working 3LO context into a
// broken Basic-auth one.
func TestLoginRenewKeepsAnOAuthContextOnTheOAuthPath(t *testing.T) {
	_, port := setupOAuthLogin(t)
	writeConfigInPlace(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    store: insecure
    products:
      jira:
        credential_kind: atlassian-oauth
        token_base: site
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
`)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})
	root, _, _ := loginCmd(t, "s3cr3t-fixture",
		"--renew", "--context", "acme",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	if err := root.Execute(); err != nil {
		t.Fatalf("renewing an OAuth context: %v", err)
	}
	path, _ := config.Path()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pc := cfg.Contexts["acme"].Products["jira"]
	if pc.CredentialKind != kindAtlassianOAuth {
		t.Fatalf("credential_kind became %q: --renew must reuse the context's own credential kind", pc.CredentialKind)
	}
	if pc.OAuth == nil || pc.OAuth.ClientID != "client-1" {
		t.Fatal("--renew must reuse the recorded client id rather than asking for it again")
	}
	// The fixture deliberately arrives with a stale api-token token_base:
	// 3LO is gateway-only (§2.2), so leaving it would send every later
	// request to https://{site} with a bearer token. Without this
	// preloaded value the clearing line survived deletion untested.
	if pc.TokenBase != "" {
		t.Fatalf("token_base = %q; an OAuth login must clear the api-token classification", pc.TokenBase)
	}
	st := openInsecureStore(t)
	if _, err := st.Get(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindRefresh)); err != nil {
		t.Fatalf("the renewed refresh token was not stored: %v", err)
	}
}

// TestLoginRenewNamingTheContextByItsSiteStaysOnTheOAuthPath is fix round
// 5's NEW-5 regression test. runLogin's routing switch resolved the context
// name with contextName (--context or current-context only), while
// loginContext *also* derives it from --site. With no current context,
// `atl login --renew --site acme.atlassian.net --token-stdin` therefore saw
// name == "" in the switch — every f.renew predicate false — and landed on
// the API-token path with a fully resolved 3LO context, rewriting
// credential_kind to api-token and exiting 0 with a success line. Same harm
// as TestLoginRenewKeepsAnOAuthContextOnTheOAuthPath, reached through the
// second name-resolution path rather than the first; both now share
// loginContextName.
//
// The fixture has an empty current-context, which is what made the two
// resolutions disagree.
func TestLoginRenewNamingTheContextByItsSiteStaysOnTheOAuthPath(t *testing.T) {
	_, port := setupOAuthLogin(t)
	writeConfigInPlace(t, `version: 1
current-context: ""
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    store: insecure
    products:
      jira:
        credential_kind: atlassian-oauth
        token_base: site
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
`)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})
	// The context carries an email, so the API-token path would run to
	// completion rather than stopping on a missing flag: the bug's full
	// harm — a silently rewritten credential_kind and exit 0 — is what the
	// assertions below have to catch. A probe is the API-token path's
	// fingerprint (§4.3), so it must stay at zero.
	probes := stubProbe(t, product.KindScopedToken, nil)

	root, out, _ := loginCmd(t, "s3cr3t-fixture",
		"--renew", "--site", "acme.atlassian.net",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	if err := root.Execute(); err != nil {
		t.Fatalf("--renew --site on a 3LO context: %v", err)
	}
	if !strings.Contains(out.String(), "Atlassian OAuth") {
		t.Fatalf("--renew --site must take the Atlassian 3LO route, got stdout %q", out.String())
	}
	if *probes != 0 {
		t.Fatalf("the credential was probed %d times: only the API-token path probes, so this renew went the wrong way", *probes)
	}
	path, _ := config.Path()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pc := cfg.Contexts["acme"].Products["jira"]
	if pc.CredentialKind != kindAtlassianOAuth {
		t.Fatalf("credential_kind became %q: naming the context by its site must not downgrade a 3LO context to an API token", pc.CredentialKind)
	}
	if _, err := openInsecureStore(t).Get(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindRefresh)); err != nil {
		t.Fatalf("the renewed refresh token was not stored: %v", err)
	}
}

// TestLoginRenewProductJiraOnAMixedContextTakesTheAtlassianRoute is the
// positive half of R3-1's rule, and the discriminator for its
// kindAtlassianOAuth arm: on a mixed context, naming the 3LO product must
// reach runOAuthLogin. Without that arm the run would fall out of the
// switch into the API-token path and quietly turn a working 3LO product
// into a Basic-auth one — the same harm
// TestLoginRenewKeepsAnOAuthContextOnTheOAuthPath guards for bare --renew.
// The Bitbucket token endpoint points at a closed port, so taking the
// Bitbucket route instead fails immediately rather than hanging.
func TestLoginRenewProductJiraOnAMixedContextTakesTheAtlassianRoute(t *testing.T) {
	_, port := setupOAuthLogin(t)
	oldBBURL := bitbucketOAuthTokenURL
	bitbucketOAuthTokenURL = "http://127.0.0.1:1/token"
	t.Cleanup(func() { bitbucketOAuthTokenURL = oldBBURL })

	writeConfigInPlace(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    bitbucket_workspace: ws
    store: insecure
    products:
      jira:
        credential_kind: atlassian-oauth
        token_base: site
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`)
	st := openInsecureStore(t)
	bbFP := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", bbFP, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, out, _ := loginCmd(t, "s3cr3t-fixture",
		"--renew", "--context", "acme", "--product", "jira",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	if err := root.Execute(); err != nil {
		t.Fatalf("--renew --product jira on a mixed context: %v", err)
	}
	if !strings.Contains(out.String(), "Atlassian OAuth") {
		t.Fatalf("--product jira must take the Atlassian 3LO route, got stdout %q", out.String())
	}
	jiraFP := store.Fingerprint("client-1")
	if got, err := st.Get(store.OAuthKey("acme", jiraFP, store.KindRefresh)); err != nil || got == "" {
		t.Fatalf("the Jira grant did not rotate (err=%v, got=%q): the renew never reached the Atlassian route", err, got)
	}
	if got, _ := st.Get(store.OAuthKey("acme", bbFP, store.KindRefresh)); got != "bb-refresh-0" {
		t.Fatalf("the Bitbucket grant rotated to %q on a --product jira renew", got)
	}
	pc := func() *config.Product {
		path, err := config.Path()
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Contexts["acme"].Products["jira"]
	}()
	if pc == nil || pc.CredentialKind != kindAtlassianOAuth {
		t.Fatalf("products.jira.credential_kind = %+v, want %q: the renew must not switch the credential kind", pc, kindAtlassianOAuth)
	}
}

// TestLoginRenewOnAMixedContextStaysOnAtlassian3LO is fix round 2's N-1
// regression test. A context legitimately serving Jira over Atlassian 3LO
// *and* Bitbucket over its own OAuth (spec: "Ein Kontext darf Jira per 3LO
// und Bitbucket per API-Token bedienen" — the same reasoning covers
// Bitbucket OAuth) must have `atl login --renew` (no --product) renew the
// Atlassian grant, exactly as before Bitbucket OAuth had a --renew route
// at all.
//
// The bug this guards: checking contextUsesBitbucketOAuth before
// contextUsesOAuth made every such mixed context silently take the
// Bitbucket branch on a bare --renew — the Jira 3LO grant was left
// untouched, ageing toward its 90-day lapse, and whatever secret arrived
// on --client-secret-stdin (here, the Atlassian one) would have gone out
// as HTTP Basic auth to the Bitbucket token endpoint: a cross-provider
// secret disclosure. bitbucketOAuthTokenURL is pointed at a closed local
// port for this test, so if the routing bug reappears the wrong branch
// fails loudly and immediately (connection refused) instead of silently
// leaking the secret to the real bitbucket.org or hanging on a hung dial.
func TestLoginRenewOnAMixedContextStaysOnAtlassian3LO(t *testing.T) {
	_, port := setupOAuthLogin(t)
	oldBBURL := bitbucketOAuthTokenURL
	bitbucketOAuthTokenURL = "http://127.0.0.1:1/token"
	t.Cleanup(func() { bitbucketOAuthTokenURL = oldBBURL })

	writeConfigInPlace(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    bitbucket_workspace: ws
    store: insecure
    products:
      jira:
        credential_kind: atlassian-oauth
        token_base: site
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`)
	st := openInsecureStore(t)
	bbFP := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", bbFP, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}

	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, out, _ := loginCmd(t, "s3cr3t-fixture",
		"--renew", "--context", "acme",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	if err := root.Execute(); err != nil {
		t.Fatalf("--renew on a mixed context: %v", err)
	}
	if !strings.Contains(out.String(), "Atlassian OAuth") {
		t.Fatalf("--renew on a mixed context must take the Atlassian 3LO route, got stdout %q", out.String())
	}
	if strings.Contains(out.String(), "Bitbucket OAuth") {
		t.Fatal("--renew on a mixed context must not silently renew Bitbucket instead of the Atlassian grant it was meant for")
	}

	// The Bitbucket grant must be untouched: still the seeded refresh
	// token, never redeemed against the (unreachable) Bitbucket endpoint —
	// which is exactly what would have happened had the Atlassian secret
	// been posted there.
	if got, _ := st.Get(store.OAuthKey("acme", bbFP, store.KindRefresh)); got != "bb-refresh-0" {
		t.Fatalf("the Bitbucket refresh token changed to %q: an Atlassian renew must never touch it", got)
	}

	// And the Jira grant did actually rotate: the renew reached the real
	// Atlassian route, not just skipped Bitbucket without doing anything.
	jiraFP := store.Fingerprint("client-1")
	if got, err := st.Get(store.OAuthKey("acme", jiraFP, store.KindRefresh)); err != nil || got == "" {
		t.Fatalf("the Jira/Atlassian refresh token was not stored (err=%v, got=%q): the renew did not reach the Atlassian route", err, got)
	}
}

// TestLoginRenewProductJiraOnABitbucketOAuthContextIsRefused is fix round
// 4's R3-1 regression test. `atl login --renew --product jira` on a
// Bitbucket-OAuth-only context used to reach
// `case f.renew && contextUsesBitbucketOAuth(...)` — a case that never
// consulted --product at all — rotate the Bitbucket grant, print
// "Logged in to context \"acme\" via Bitbucket OAuth" and exit 0. The user
// asked to renew Jira, atl renewed Bitbucket, said nothing about --product
// jira being unsatisfiable, and the truth only surfaced at the first Jira
// call. Note the asymmetry that hid it: the mirror case
// (--renew --product bitbucket on a 3LO-only context) has always failed
// loudly inside oauthProducts.
//
// A seeded refresh token makes "did the wrong provider get renewed?"
// observable, and fakeBrowser is registered so a reappearing bug fails on
// the assertions in milliseconds rather than hanging into
// browserFlowTimeout.
func TestLoginRenewProductJiraOnABitbucketOAuthContextIsRefused(t *testing.T) {
	_, port := setupBitbucketOAuthLogin(t)
	writeConfigInPlace(t, `version: 1
current-context: acme
contexts:
  acme:
    bitbucket_workspace: ws
    store: insecure
    products:
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`)
	st := openInsecureStore(t)
	bbFP := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", bbFP, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, out, _ := loginCmd(t, "s3cr3t-fixture",
		"--renew", "--context", "acme", "--product", "jira",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	err := root.Execute()
	if err == nil {
		t.Fatalf("--renew --product jira on a Bitbucket-OAuth context must not succeed; stdout was %q", out.String())
	}
	if code := exitcode.From(err); code != exitcode.Error {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(err.Error(), "jira") {
		t.Fatalf("the error must name the product that cannot be renewed here, got %q", err.Error())
	}
	refusal := err.Error()
	if strings.Contains(out.String(), "Logged in") {
		t.Fatalf("nothing may report a successful login here, got %q", out.String())
	}
	if got, _ := st.Get(store.OAuthKey("acme", bbFP, store.KindRefresh)); got != "bb-refresh-0" {
		t.Fatalf("the Bitbucket refresh token rotated to %q: a --product jira renew must not touch the Bitbucket grant", got)
	}
	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := cfg.Contexts["acme"].Products["jira"]; exists {
		t.Fatal("--renew must not enrol a product the context never had")
	}

	// The way out it offers has to be a command that works on *this*
	// context: a Bitbucket-only context has neither site nor email, and an
	// API-token login refuses without both, so `atl login --product jira`
	// on its own would be advice that cannot work. Extracted and run rather
	// than substring-matched (fix round 5): a substring check only ever
	// confirms the test's own expectations, and this class has come back
	// four times.
	var advised string
	for _, c := range backtickedCommands(refusal) {
		if strings.HasPrefix(c, "atl login") {
			advised = c
		}
	}
	if advised == "" {
		t.Fatalf("the refusal must name a way out, got %q", refusal)
	}
	filled := strings.NewReplacer("<host>", "acme.atlassian.net", "<you@example.com>", "me@example.com").Replace(advised)
	args := strings.Fields(filled)
	if len(args) < 2 || args[0] != "atl" || args[1] != "login" {
		t.Fatalf("advice %q is not an atl login", advised)
	}
	args = args[1:] // loginCmd prepends "login" itself
	stubProbe(t, product.KindScopedToken, nil)
	prevFetch := fetchCloudID
	fetchCloudID = func(context.Context, *http.Client, string) (string, error) { return "cid-1", nil }
	t.Cleanup(func() { fetchCloudID = prevFetch })
	enrol, _, _ := loginCmd(t, "new-token\n", append(args[1:], "--token-stdin")...)
	if err := enrol.Execute(); err != nil {
		t.Fatalf("the advised command %q does not work: %v", advised, err)
	}
	if pc := loadWrittenConfig(t).Contexts["acme"].Products["jira"]; pc == nil || pc.CredentialKind != kindAPIToken {
		t.Fatalf("the advised command ran but enrolled nothing: products.jira = %+v", pc)
	}
}

// TestLoginRenewTwoProductsOfDifferentKindsIsRefused pins the other half of
// R3-1's rule: on a mixed context, naming a 3LO product and a Bitbucket
// OAuth product in one --renew asks for two separate credentials to be
// renewed by one run. Before fix round 4 this combination silently took
// the Atlassian branch (oauthTargetsBitbucketOnly is false for two
// products, so the explicit-selection case did not fire) and reported
// success while the Bitbucket grant kept ageing.
func TestLoginRenewTwoProductsOfDifferentKindsIsRefused(t *testing.T) {
	_, port := setupOAuthLogin(t)
	oldBBURL := bitbucketOAuthTokenURL
	bitbucketOAuthTokenURL = "http://127.0.0.1:1/token"
	t.Cleanup(func() { bitbucketOAuthTokenURL = oldBBURL })

	writeConfigInPlace(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    bitbucket_workspace: ws
    store: insecure
    products:
      jira:
        credential_kind: atlassian-oauth
        token_base: site
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`)
	st := openInsecureStore(t)
	bbFP := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", bbFP, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	root, out, _ := loginCmd(t, "s3cr3t-fixture",
		"--renew", "--context", "acme", "--product", "jira", "--product", "bitbucket",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	err := root.Execute()
	if err == nil {
		t.Fatalf("one --renew cannot renew two different credential kinds; stdout was %q", out.String())
	}
	if !strings.Contains(err.Error(), kindAtlassianOAuth) || !strings.Contains(err.Error(), kindBitbucketOAuth) {
		t.Fatalf("the error must name both kinds it cannot renew at once, got %q", err.Error())
	}
	if got, _ := st.Get(store.OAuthKey("acme", bbFP, store.KindRefresh)); got != "bb-refresh-0" {
		t.Fatalf("nothing may rotate on a refused renew, got %q", got)
	}
}

// TestLoginRenewProductBitbucketOnAMixedContextTakesBitbucketOAuthRoute is
// fix round 3's NEW-2 positive discriminator, complementing
// TestLoginRenewOnAMixedContextStaysOnAtlassian3LO (the bare --renew case,
// which correctly stays on Atlassian) and
// TestLoginRenewProductBitbucketOnAPITokenContextRenewsTheAPIToken
// (auth_test.go; the api-token case, which must never take this route at
// all). On the exact same kind of mixed context — Jira over Atlassian
// 3LO, Bitbucket over its own OAuth — an explicit --renew --product
// bitbucket must steer at the Bitbucket grant instead of falling through
// to contextUsesOAuth's Atlassian branch.
//
// This is what actually exercises runLogin's explicit-selection case
// end to end with it evaluating true: without it (or with it deleted
// outright), a mixed context has an Atlassian 3LO product, so
// contextUsesOAuth would still win and this test would see the Atlassian
// route instead — proving the case is reachable and needed, not just its
// added contextUsesBitbucketOAuth conjunct (NEW-1's fix, pinned
// separately).
func TestLoginRenewProductBitbucketOnAMixedContextTakesBitbucketOAuthRoute(t *testing.T) {
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "insecure")
	t.Setenv("ATL_STORE_FILE", filepath.Join(configDir(t), "credentials.json"))
	var calls atomic.Int64
	fakeBitbucketTokenEndpoint(t, &calls)
	port := freePort(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})

	writeConfigInPlace(t, `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    bitbucket_workspace: ws
    store: insecure
    products:
      jira:
        credential_kind: atlassian-oauth
        oauth:
          client_id: client-1
      bitbucket:
        credential_kind: bitbucket-oauth
        oauth:
          client_id: bb-client-1
`)
	st := openInsecureStore(t)
	bbFP := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", bbFP, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}
	jiraFP := store.Fingerprint("client-1")
	if err := st.Set(store.OAuthKey("acme", jiraFP, store.KindRefresh), "jira-refresh-0"); err != nil {
		t.Fatal(err)
	}

	root, out, _ := loginCmd(t, "s3cr3t-fixture",
		"--renew", "--context", "acme", "--product", "bitbucket",
		"--client-secret-stdin",
		"--redirect-uri", "http://127.0.0.1:"+port+"/callback")
	if err := root.Execute(); err != nil {
		t.Fatalf("--renew --product bitbucket on a mixed context: %v", err)
	}
	if !strings.Contains(out.String(), "Bitbucket OAuth") {
		t.Fatalf("explicit --product bitbucket must take the Bitbucket route, got stdout %q", out.String())
	}
	if strings.Contains(out.String(), "Atlassian OAuth") {
		t.Fatal("explicit --product bitbucket must not take the Atlassian route instead")
	}

	// The Bitbucket grant rotated; the Jira grant, untouched by this
	// invocation, did not.
	if got, _ := st.Get(store.OAuthKey("acme", bbFP, store.KindRefresh)); got != "bb-refresh-1" {
		t.Fatalf("the Bitbucket refresh token = %q, want the rotated one: the renew did not reach the Bitbucket route", got)
	}
	if got, _ := st.Get(store.OAuthKey("acme", jiraFP, store.KindRefresh)); got != "jira-refresh-0" {
		t.Fatalf("the Jira refresh token changed to %q: a Bitbucket-scoped renew must not touch it", got)
	}
}

// TestLoginHelpDoesNotClaimAtlassianOAuthCoversBitbucket is fix round 2's
// N-5(c) regression test. Before this round, `atl login`'s Long text said
// an API token is the way to go "for Bitbucket, which Atlassian OAuth does
// not authenticate against at all" — true when it was written (Bitbucket
// OAuth had no --oauth route at all), false since fix round 1 wired one.
// The --oauth flag's own help and --redirect-uri's help had the same
// staleness: both described only the Atlassian 3LO registration path.
func TestLoginHelpDoesNotClaimAtlassianOAuthCoversBitbucket(t *testing.T) {
	c := NewLoginCommand()
	if strings.Contains(c.Long, "for Bitbucket, which Atlassian OAuth\ndoes not authenticate against at all") {
		t.Fatalf("the Long help still claims OAuth cannot reach Bitbucket at all, but --oauth --product bitbucket now does: %q", c.Long)
	}
	if !strings.Contains(c.Long, "--product bitbucket") {
		t.Fatalf("the Long help must mention the real Bitbucket OAuth route (--oauth --product bitbucket), got %q", c.Long)
	}
	oauthHelp := c.Flags().Lookup("oauth").Usage
	if !strings.Contains(oauthHelp, "bitbucket") {
		t.Fatalf("--oauth's help must mention the Bitbucket route, got %q", oauthHelp)
	}
	redirectHelp := c.Flags().Lookup("redirect-uri").Usage
	if strings.Contains(redirectHelp, "Developer Console") {
		t.Fatalf("--redirect-uri's help must not claim every registration happens in the Developer Console — a Bitbucket OAuth consumer is registered in the workspace's own settings, got %q", redirectHelp)
	}
}

func TestReadClientSecretNeverComesFromAnArgument(t *testing.T) {
	c := NewLoginCommand()
	if f := c.Flags().Lookup("client-secret"); f != nil {
		t.Fatal("there must be no --client-secret flag: secrets never travel in argv (spec §4.7)")
	}
	for _, name := range []string{"client-secret-stdin", "client-secret-file"} {
		if c.Flags().Lookup(name) == nil {
			t.Fatalf("--%s must exist as the way to pass the secret", name)
		}
	}
}

func assertNothingStored(t *testing.T) {
	t.Helper()
	st := openInsecureStore(t)
	keys, err := st.List("atl:")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Fatalf("a failed login must store nothing, found %v", keys)
	}
}

// writeConfigInPlace overwrites the config file of the temp home the test
// is already using, without moving XDG_CONFIG_HOME again.
func writeConfigInPlace(t *testing.T, yaml string) {
	t.Helper()
	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newStubTokenServer answers every POST /token with a fixed body.
func newStubTokenServer(t *testing.T, body string) string {
	t.Helper()
	srv := &http.Server{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		time.Sleep(10 * time.Millisecond)
	})
	return "http://" + ln.Addr().String()
}

// C-1 end to end: one login for two products, then a rotation. The second
// product must find the token the first one's rotation produced and
// exchange nothing.
//
// This is the case TestOAuthLoginWritesWhatItLearned could not see: it
// creates both products but never rotates, so it was satisfied by both the
// correct shared-grant layout and the broken per-product one.
func TestOneGrantForTwoProductsRotatesOnceEndToEnd(t *testing.T) {
	calls, port := setupOAuthLogin(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})
	root, _, _ := loginCmd(t, "s3cr3t-fixture", oauthLoginArgs(t, port)...)
	if err := root.Execute(); err != nil {
		t.Fatalf("oauth login: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the login itself made %d exchanges, want 1", n)
	}

	// Exactly one grant is stored, whatever the product count.
	st := openInsecureStore(t)
	keys, err := st.List("atl:")
	if err != nil {
		t.Fatal(err)
	}
	// Three credential entries plus the site binding the login recorded
	// next to them (final review C-1) -- still one set for both products.
	if len(keys) != 4 {
		t.Fatalf("two products of one grant must share four entries, got %v", keys)
	}

	// Drop the cached access token so the next call has to rotate.
	refresh := newTestRoot()
	refresh.SetOut(&strings.Builder{})
	refresh.SetErr(&strings.Builder{})
	refresh.SetArgs([]string{"auth", "refresh", "acme"})
	if err := refresh.Execute(); err != nil {
		t.Fatalf("auth refresh: %v", err)
	}

	apply := func(p product.Product) string {
		target, err := resolveTarget(flagCmd(t, ""), p)
		if err != nil {
			t.Fatalf("resolveTarget %s: %v", p, err)
		}
		req, _ := http.NewRequest(http.MethodGet, target.BaseURL, nil)
		if err := target.Auth.Apply(req); err != nil {
			t.Fatalf("Apply %s: %v", p, err)
		}
		return req.Header.Get("Authorization")
	}

	jira := apply(product.Jira)
	confluence := apply(product.Confluence)
	if jira != confluence {
		t.Fatalf("jira got %q and confluence %q: one grant issues one access token", jira, confluence)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d exchanges in total, want 2 (the login and one rotation): a second redemption of a rotated refresh token is what revokes the whole grant", n)
	}
}

// I-1: the loopback restriction on --redirect-uri is the only thing
// keeping the authorization code on this machine. With it removed,
// `--redirect-uri https://evil.example/cb` sends the code straight to a
// foreign host and the rest of the suite — which only ever uses
// 127.0.0.1 — stays green.
func TestRedirectURIMustBeLoopbackAndHTTP(t *testing.T) {
	cases := []struct {
		name, uri, wants string
	}{
		{"a foreign host", "https://evil.example/cb", "localhost"},
		{"a foreign host over http", "http://evil.example/cb", "localhost"},
		{"a non-http scheme", "myapp://callback", "http URL"},
		// The listener binds 127.0.0.1, so accepting ::1 would mean
		// waiting five minutes for a callback that cannot arrive.
		{"the v6 loopback the listener does not bind", "http://[::1]:8976/cb", "localhost"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, port := setupOAuthLogin(t)
			// Every case here must be refused before a listener exists;
			// if that regresses, the flow would otherwise sit out the
			// full five-minute wait before the assertions below run.
			oldTimeout := browserFlowTimeout
			browserFlowTimeout = 200 * time.Millisecond
			t.Cleanup(func() { browserFlowTimeout = oldTimeout })
			// If the guard is gone, this browser stand-in is what would
			// carry the code away; it also proves no listener was started,
			// because it is never called.
			opened := false
			old := browserOpener
			browserOpener = func(string) error { opened = true; return nil }
			t.Cleanup(func() { browserOpener = old })
			_ = port

			args := []string{
				"--oauth", "--context", "acme",
				"--site", "acme.atlassian.net", "--cloud-id", "cid-1",
				"--client-id", "client-1", "--client-secret-stdin",
				"--redirect-uri", c.uri,
			}
			root, _, _ := loginCmd(t, "s3cr3t-fixture", args...)
			err := root.Execute()
			if err == nil {
				t.Fatalf("--redirect-uri %q must be refused: the authorisation code would be delivered off this machine", c.uri)
			}
			if code := exitcode.From(err); code != exitcode.Error {
				t.Fatalf("exit %d, want 1", code)
			}
			if !strings.Contains(err.Error(), c.wants) {
				t.Fatalf("message %q should name what is required (%q)", err.Error(), c.wants)
			}
			if opened {
				t.Fatal("no browser may be opened and no listener started for a rejected redirect URI")
			}
			assertNothingStored(t)
		})
	}
}

// TestOAuthLoginRegistersTheClientSecret is final review I-1 for the one
// secret that never comes out of the store on the path that first sees it.
// It travels in the token exchange's body, and that endpoint's own
// error_description is quoted back into atl's messages
// (parseTokenExchangeResponse), so an unregistered secret is a secret that
// can be printed.
func TestOAuthLoginRegistersTheClientSecret(t *testing.T) {
	const secret = "CLIENT-SECRET-FROM-STDIN-4444"
	_, port := setupOAuthLogin(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})
	if masked(secret) {
		t.Fatal("the fixture secret is masked before anything read it; the test proves nothing")
	}
	root, _, _ := loginCmd(t, secret, oauthLoginArgs(t, port)...)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if !masked(secret) {
		t.Fatal("the OAuth client secret must be registered for redaction when it is read")
	}
}

// TestBrowserDoesNotInheritSecrets is final review M-1 for the other child
// process atl starts. A browser is usually the user's whole desktop
// session, and it has no business receiving ATL_TOKEN or the passphrase
// that unlocks the encrypted credential store.
func TestBrowserDoesNotInheritSecrets(t *testing.T) {
	t.Setenv("ATL_TOKEN", "browser-would-see-this-token")
	t.Setenv("ATL_JIRA_TOKEN", "browser-would-see-this-jira-token")
	t.Setenv("ATL_STORE_PASSPHRASE", "browser-would-see-this-passphrase")
	t.Setenv("ATL_CONTEXT", "acme")

	env := strings.Join(browserCommand("https://auth.atlassian.com/authorize?x=1").Env, "\n")
	if env == "" {
		t.Fatal("cmd.Env is unset, so the browser inherits everything atl has")
	}
	for _, secret := range []string{"browser-would-see-this-token", "browser-would-see-this-jira-token", "browser-would-see-this-passphrase"} {
		if strings.Contains(env, secret) {
			t.Errorf("the browser would inherit %q", secret)
		}
	}
	if !strings.Contains(env, "ATL_CONTEXT=acme") {
		t.Error("the browser lost non-secret variables too, which is not what this guard is for")
	}
}
