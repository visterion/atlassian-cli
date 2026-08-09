package cmd

import (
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
	"github.com/ufelmann/atlassian-cli/internal/auth/store"
	"github.com/ufelmann/atlassian-cli/internal/config"
	"github.com/ufelmann/atlassian-cli/internal/exitcode"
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

	root, out, _ := loginCmd(t, "s3cr3t", oauthLoginArgs(t, port)...)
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
		if _, err := st.Get(store.Key("acme", "jira", kind)); err != nil {
			t.Fatalf("%s was not stored: %v", kind, err)
		}
	}
	if got, _ := st.Get(store.Key("acme", "jira", store.KindClientSecret)); got != "s3cr3t" {
		t.Fatalf("the client secret must be stored so non-interactive refreshes work (spec §4.4), got %q", got)
	}
	if !strings.Contains(out.String(), "lapses") {
		t.Fatalf("the summary must name the computed lapse date, got %q", out.String())
	}
	// A secret must never appear in the output.
	if strings.Contains(out.String(), "s3cr3t") {
		t.Fatalf("the client secret leaked into stdout: %q", out.String())
	}
}

func TestOAuthLoginDeclinedIsExit2AndStoresNothing(t *testing.T) {
	_, port := setupOAuthLogin(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"error": {"access_denied"}, "state": {u.Query().Get("state")}}
	})

	root, _, _ := loginCmd(t, "s3cr3t", oauthLoginArgs(t, port)...)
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
	_, port := setupOAuthLogin(t)
	fakeBrowser(t, func(*url.URL) url.Values {
		return url.Values{"code": {"planted"}, "state": {"not-the-state-atl-sent"}}
	})

	root, _, _ := loginCmd(t, "s3cr3t", oauthLoginArgs(t, port)...)
	err := root.Execute()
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
	old := oauthTokenURL
	oauthTokenURL = srv + "/token"
	t.Cleanup(func() { oauthTokenURL = old })

	port := freePort(t)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})
	root, _, _ := loginCmd(t, "s3cr3t", oauthLoginArgs(t, port)...)
	err := root.Execute()
	if err == nil {
		t.Fatal("a login without a refresh token must fail")
	}
	if !strings.Contains(err.Error(), "offline_access") {
		t.Fatalf("the message must name the missing scope, got %q", err.Error())
	}
	assertNothingStored(t)
}

func TestOAuthLoginRefusesBitbucket(t *testing.T) {
	_, port := setupOAuthLogin(t)
	args := append(oauthLoginArgs(t, port), "--product", "bitbucket")
	root, _, _ := loginCmd(t, "s3cr3t", args...)
	err := root.Execute()
	if err == nil {
		t.Fatal("3LO does not authenticate against Bitbucket and the login must say so rather than storing something useless")
	}
	if !strings.Contains(err.Error(), "Bitbucket") {
		t.Fatalf("got %q", err.Error())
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
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
`)
	fakeBrowser(t, func(u *url.URL) url.Values {
		return url.Values{"code": {"the-code"}, "state": {u.Query().Get("state")}}
	})
	root, _, _ := loginCmd(t, "s3cr3t",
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
	st := openInsecureStore(t)
	if _, err := st.Get(store.Key("acme", "jira", store.KindRefresh)); err != nil {
		t.Fatalf("the renewed refresh token was not stored: %v", err)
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
