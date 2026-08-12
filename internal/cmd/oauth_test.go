package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/visterion/atlassian-cli/internal/auth"
	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// No t.Parallel in this package (see api_test.go): these tests move
// process-wide state (XDG_CONFIG_HOME, ATL_STORE) around.

const oauthConfig = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: me@example.com
    store: insecure
    products:
      jira:
        credential_kind: atlassian-oauth
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
`

// fakeTokenEndpoint is a minimal stand-in for auth.atlassian.com/oauth/token
// that rotates its refresh token the way Atlassian documents.
func fakeTokenEndpoint(t *testing.T, calls *atomic.Int64) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"access-%d","refresh_token":"refresh-%d","expires_in":3600,"token_type":"Bearer"}`, n, n)
	}))
	t.Cleanup(srv.Close)
	oldURL, oldHosts := oauthTokenURL, oauthTokenHosts
	oauthTokenURL = srv.URL + "/token"
	// The endpoint and the hosts it is allowed to live on are replaced
	// together: production overrides neither.
	oauthTokenHosts = transport.Allowlist{SiteHost: "127.0.0.1"}
	t.Cleanup(func() { oauthTokenURL, oauthTokenHosts = oldURL, oldHosts })
	return srv.URL
}

const bitbucketOAuthConfig = `version: 1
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
`

// fakeBitbucketTokenEndpoint stands in for
// bitbucket.org/site/oauth2/access_token. Unlike fakeTokenEndpoint above it
// checks HTTP Basic auth (client_id:secret) instead of a JSON body — that
// is how Bitbucket's endpoint actually authenticates the client
// (internal/auth/oauth_bitbucket.go, verified against
// developer.atlassian.com/cloud/bitbucket/oauth-2/ and
// support.atlassian.com's "Use OAuth on Bitbucket Cloud").
func fakeBitbucketTokenEndpoint(t *testing.T, calls *atomic.Int64) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if user, pass, ok := r.BasicAuth(); !ok || user != "bb-client-1" || pass != "s3cr3t-fixture" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"invalid_client"}`)
			return
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"bb-access-%d","refresh_token":"bb-refresh-%d","expires_in":7200,"token_type":"bearer"}`, n, n)
	}))
	t.Cleanup(srv.Close)
	oldURL, oldHosts := bitbucketOAuthTokenURL, bitbucketOAuthTokenHosts
	bitbucketOAuthTokenURL = srv.URL + "/token"
	// The endpoint and the hosts it is allowed to live on are replaced
	// together, exactly like fakeTokenEndpoint does for the Atlassian
	// pair: production overrides neither.
	bitbucketOAuthTokenHosts = transport.Allowlist{SiteHost: "127.0.0.1"}
	t.Cleanup(func() { bitbucketOAuthTokenURL, bitbucketOAuthTokenHosts = oldURL, oldHosts })
	return srv.URL
}

func configDir(t *testing.T) string {
	t.Helper()
	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(path)
}

func openInsecureStore(t *testing.T) store.Store {
	t.Helper()
	st, err := store.Open(store.Selection{Mode: "insecure", Path: filepath.Join(configDir(t), "credentials.json")})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// TestResolveTargetOAuthRotatesAndRecordsWhatItLearned is the end-to-end
// proof that the authenticator is actually reachable from a command: the
// gateway base, the bearer header, the rotated refresh token in the store
// and the expiry plus rotation time back in the config file. Every one of
// those is a promise §4.4 makes, and each is worthless if some later
// invocation cannot see it.
func TestResolveTargetOAuthRotatesAndRecordsWhatItLearned(t *testing.T) {
	writeConfig(t, oauthConfig)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	var calls atomic.Int64
	fakeTokenEndpoint(t, &calls)

	st := openInsecureStore(t)
	if err := st.Set(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindRefresh), "refresh-0"); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindClientSecret), "s3cr3t-fixture"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, st, store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindSiteBinding), "acme.atlassian.net")

	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatalf("resolveTarget: %v", err)
	}
	// 3LO is gateway-only (spec §2.2): no probe, no token_base.
	if target.BaseURL != "https://api.atlassian.com/ex/jira/cid-1" {
		t.Fatalf("base URL %q, want the gateway base", target.BaseURL)
	}
	if target.Auth.Kind() != "atlassian-oauth" {
		t.Fatalf("authenticator kind %q", target.Auth.Kind())
	}

	req, err := http.NewRequest(http.MethodGet, target.BaseURL+"/rest/api/3/myself", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Auth.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer access-1" {
		t.Fatalf("Authorization = %q, want the bearer access token", got)
	}

	if got, _ := st.Get(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindRefresh)); got != "refresh-1" {
		t.Fatalf("the store holds refresh token %q, want the rotated one", got)
	}
	if got, _ := st.Get(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindAccess)); got != "access-1" {
		t.Fatalf("the store holds access token %q, want it cached", got)
	}

	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pc := cfg.Contexts["acme"].Products["jira"]
	if pc.AccessTokenExpiresAt == nil {
		t.Fatal("the access token expiry must be recorded, or every later invocation rotates again")
	}
	if d := time.Until(*pc.AccessTokenExpiresAt); d < 55*time.Minute || d > time.Hour+time.Minute {
		t.Fatalf("recorded expiry is %v away, want about an hour", d)
	}
	if pc.LastRotationAt == nil {
		t.Fatal("the rotation time must be recorded: it is the only date atl can honestly report about the grant (§3.5)")
	}

	// A second invocation — a fresh resolveTarget over the same files, i.e.
	// what the next `atl` process sees — must not call the endpoint again.
	target2, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodGet, target2.BaseURL, nil)
	if err := target2.Auth.Apply(req2); err != nil {
		t.Fatal(err)
	}
	if got := req2.Header.Get("Authorization"); got != "Bearer access-1" {
		t.Fatalf("second invocation got %q, want the cached access token", got)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d token endpoint calls across two invocations, want 1", n)
	}
}

// TestResolveTargetBitbucketOAuthRotatesAndUsesTheGrantScopedKey is C-1's
// end-to-end proof for the Bitbucket provider, mirroring
// TestResolveTargetOAuthRotatesAndRecordsWhatItLearned above: the
// authenticator is reachable from resolveTarget, produces a bearer header,
// rotates the refresh token, and caches the access token — and (I-3) does
// all of that under the grant-scoped store.OAuthKey, never the
// product-scoped store.Key a stale credentialKeyFor check would have used.
func TestResolveTargetBitbucketOAuthRotatesAndUsesTheGrantScopedKey(t *testing.T) {
	writeConfig(t, bitbucketOAuthConfig)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	var calls atomic.Int64
	fakeBitbucketTokenEndpoint(t, &calls)

	st := openInsecureStore(t)
	fp := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", fp, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(store.OAuthKey("acme", fp, store.KindClientSecret), "s3cr3t-fixture"); err != nil {
		t.Fatal(err)
	}
	// The context this fixture writes has no site at all (a Bitbucket-only
	// context), which is what an `atl login --oauth --product bitbucket`
	// would have bound the grant to.
	bindSite(t, st, store.OAuthKey("acme", fp, store.KindSiteBinding), "")

	target, err := resolveTarget(flagCmd(t, ""), product.Bitbucket)
	if err != nil {
		t.Fatalf("resolveTarget: %v", err)
	}
	if target.BaseURL != "https://api.bitbucket.org" {
		t.Fatalf("base URL %q, want the single Bitbucket base (spec §2.2)", target.BaseURL)
	}
	if target.Auth.Kind() != "bitbucket-oauth" {
		t.Fatalf("authenticator kind %q", target.Auth.Kind())
	}

	req, err := http.NewRequest(http.MethodGet, target.BaseURL+"/2.0/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Auth.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer bb-access-1" {
		t.Fatalf("Authorization = %q, want the bearer access token", got)
	}

	// I-3: the rotated refresh token must land under the grant-scoped key
	// this authenticator actually reads and writes, and must never also
	// appear under the product-scoped key credentialKeyFor used to return
	// before it learned about bitbucket-oauth.
	if got, _ := st.Get(store.OAuthKey("acme", fp, store.KindRefresh)); got != "bb-refresh-1" {
		t.Fatalf("the store holds refresh token %q under the grant-scoped key, want the rotated one", got)
	}
	if got, _ := st.Get(store.OAuthKey("acme", fp, store.KindAccess)); got != "bb-access-1" {
		t.Fatalf("the store holds access token %q under the grant-scoped key, want it cached", got)
	}
	if _, err := st.Get(store.Key("acme", "bitbucket", store.KindRefresh)); err == nil {
		t.Fatal("the credential must not also land under the product-scoped key: two keys for one rotating grant is the Task 9 C-1 bug")
	}

	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pc := cfg.Contexts["acme"].Products["bitbucket"]
	if pc.AccessTokenExpiresAt == nil {
		t.Fatal("the access token expiry must be recorded, or every later invocation rotates again")
	}
	if d := time.Until(*pc.AccessTokenExpiresAt); d < 115*time.Minute || d > 2*time.Hour+time.Minute {
		t.Fatalf("recorded expiry is %v away, want about two hours", d)
	}
	if pc.LastRotationAt == nil {
		t.Fatal("the rotation time must be recorded")
	}

	// A second invocation must not call the endpoint again (spec §4.4's
	// access-token cache).
	target2, err := resolveTarget(flagCmd(t, ""), product.Bitbucket)
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodGet, target2.BaseURL, nil)
	if err := target2.Auth.Apply(req2); err != nil {
		t.Fatal(err)
	}
	if got := req2.Header.Get("Authorization"); got != "Bearer bb-access-1" {
		t.Fatalf("second invocation got %q, want the cached access token", got)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d token endpoint calls across two invocations, want 1", n)
	}
}

// TestAuthStatusReportsTheBitbucketOAuthGrantAsStored is I-3's regression
// test for `atl auth status` specifically: before credentialKeyFor learned
// about bitbucket-oauth, status looked for the credential under the
// product-scoped key nothing ever wrote and reported credential_stored:
// false for a grant that was sitting in the keyring the whole time.
func TestAuthStatusReportsTheBitbucketOAuthGrantAsStored(t *testing.T) {
	writeConfig(t, bitbucketOAuthConfig)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	st := openInsecureStore(t)
	fp := store.Fingerprint("bb-client-1")
	if err := st.Set(store.OAuthKey("acme", fp, store.KindRefresh), "bb-refresh-0"); err != nil {
		t.Fatal(err)
	}

	root := newTestRoot()
	var out, errBuf strings.Builder
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetArgs([]string{"auth", "status", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatalf("auth status: %v (stderr %q)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), `"credential_stored":true`) {
		t.Fatalf(`status must report the Bitbucket OAuth grant as stored, got:%s`, out.String())
	}
}

// A logout must make the OAuth context stop working — including through
// the cached access token, which §4.4b calls out explicitly because it
// would otherwise keep the user signed in for up to an hour after they
// asked to be signed out.
func TestLogoutRemovesTheCachedOAuthAccessToken(t *testing.T) {
	writeConfig(t, oauthConfig)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	st := openInsecureStore(t)
	for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		if err := st.Set(store.Key("acme", "jira", k), "value"); err != nil {
			t.Fatal(err)
		}
	}

	cmd := NewLogoutCommand()
	cmd.SetOut(&strings.Builder{})
	cmd.SetErr(&strings.Builder{})
	cmd.SetArgs([]string{"acme"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("logout: %v", err)
	}
	for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		if v, err := st.Get(store.Key("acme", "jira", k)); err == nil {
			t.Fatalf("%s survived the logout with value %q", k, v)
		}
	}
}

func TestWarnGrantAgeOnlyAfterDay60AndOnlyForOAuth(t *testing.T) {
	now := time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC)
	rot := func(daysAgo int) *time.Time {
		v := now.AddDate(0, 0, -daysAgo)
		return &v
	}
	cases := []struct {
		name string
		pc   *config.Product
		want string
	}{
		{"day 59 is silent", &config.Product{CredentialKind: kindAtlassianOAuth, LastRotationAt: rot(59)}, ""},
		{"day 61 hints", &config.Product{CredentialKind: kindAtlassianOAuth, LastRotationAt: rot(61)}, "lapses on"},
		{"an api token never hints", &config.Product{CredentialKind: kindAPIToken, LastRotationAt: rot(80)}, ""},
		{"no rotation recorded, no invented date", &config.Product{CredentialKind: kindAtlassianOAuth}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var b strings.Builder
			warnGrantAge(&b, "acme", product.Jira, c.pc, now)
			if c.want == "" {
				if b.Len() != 0 {
					t.Fatalf("expected silence, got %q", b.String())
				}
				return
			}
			if !strings.Contains(b.String(), c.want) {
				t.Fatalf("hint %q does not contain %q", b.String(), c.want)
			}
			// The date must be the computed 90-day deadline, not a guess.
			want := auth.GrantLapsesAt(*c.pc.LastRotationAt).Format("2006-01-02")
			if !strings.Contains(b.String(), want) {
				t.Fatalf("hint %q must name the computed lapse date %s", b.String(), want)
			}
		})
	}
}

// The hint must ride on ordinary commands, not just on `atl auth status`
// (spec §3.5: "ab Tag 60 bei jedem Aufruf").
func TestResolveTargetEmitsTheGrantHintOnStderr(t *testing.T) {
	old := timeNow
	defer func() { timeNow = old }()

	writeConfig(t, oauthConfig+"        last_rotation_at: 2026-05-01T00:00:00Z\n")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	timeNow = func() time.Time { return time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC) }

	var calls atomic.Int64
	fakeTokenEndpoint(t, &calls)
	st := openInsecureStore(t)
	if err := st.Set(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindRefresh), "refresh-0"); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindClientSecret), "s3cr3t-fixture"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, st, store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindSiteBinding), "acme.atlassian.net")

	c := flagCmd(t, "")
	var errBuf strings.Builder
	c.SetErr(&errBuf)
	if _, err := resolveTarget(c, product.Jira); err != nil {
		t.Fatalf("resolveTarget: %v", err)
	}
	if !strings.Contains(errBuf.String(), "lapses on 2026-07-30") {
		t.Fatalf("stderr %q must carry the day-60 hint with the computed lapse date", errBuf.String())
	}
}

func TestOAuthForBitbucketIsRefusedWithTheReason(t *testing.T) {
	writeConfig(t, `version: 1
current-context: acme
contexts:
  acme:
    bitbucket_workspace: ws
    email: me@example.com
    store: insecure
    products:
      bitbucket:
        credential_kind: atlassian-oauth
        oauth:
          client_id: client-1
`)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	_, err := resolveTarget(flagCmd(t, ""), product.Bitbucket)
	if err == nil {
		t.Fatal("a 3LO token does not authenticate against api.bitbucket.org and must not be tried")
	}
	if !strings.Contains(err.Error(), "Bitbucket") {
		t.Fatalf("the message must explain that Bitbucket is a separate OAuth system, got %q", err.Error())
	}
}

func TestConfigOAuthStateClearsTheExpiryWhenNothingIsCached(t *testing.T) {
	writeConfig(t, oauthConfig)
	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	s := configOAuthState{path: path, context: "acme", product: "jira"}
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)

	if err := s.Record(now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	got, err := s.AccessExpiry()
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(now.Add(time.Hour)) {
		t.Fatalf("AccessExpiry = %v, want the recorded value", got)
	}

	// The V-1 fallback: a zero expiry means "nothing is cached" and must
	// leave no date behind for another process to trust.
	if err := s.Record(time.Time{}, now); err != nil {
		t.Fatal(err)
	}
	got, err = s.AccessExpiry()
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsZero() {
		t.Fatalf("AccessExpiry = %v, want the zero time", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "access_token_expires_at") {
		t.Fatalf("the stale expiry must be removed from the file, not just from the struct:\n%s", raw)
	}
	if !strings.Contains(string(raw), "last_rotation_at") {
		t.Fatalf("the rotation time must still be recorded:\n%s", raw)
	}
}

// `atl auth status` is where the honest form of the 3LO expiry story
// lives (spec §3.5): the last rotation and the date it computes to, in
// both output modes. The raw output is asserted, not just the struct — a
// field that never reaches stdout is not a report.
func TestAuthStatusShowsTheComputedGrantLapseDate(t *testing.T) {
	old := timeNow
	defer func() { timeNow = old }()
	timeNow = func() time.Time { return time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC) }

	writeConfig(t, oauthConfig+"        last_rotation_at: 2026-08-01T00:00:00Z\n")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	st := openInsecureStore(t)
	if err := st.Set(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindRefresh), "refresh-0"); err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"text", "json"} {
		t.Run(mode, func(t *testing.T) {
			root := newTestRoot()
			var out, errBuf strings.Builder
			root.SetOut(&out)
			root.SetErr(&errBuf)
			args := []string{"auth", "status"}
			if mode == "json" {
				args = append(args, "--json")
			}
			root.SetArgs(args)
			if err := root.Execute(); err != nil {
				t.Fatalf("auth status: %v (stderr %q)", err, errBuf.String())
			}
			// 2026-08-01 + 90 days.
			if !strings.Contains(out.String(), "2026-10-30") {
				t.Fatalf("%s output must carry the computed lapse date:\n%s", mode, out.String())
			}
			if mode == "json" && !strings.Contains(out.String(), `"grant_lapses_at"`) {
				t.Fatalf("the JSON must name the field a program reads:\n%s", out.String())
			}
		})
	}
}

func newTestRoot() *cobra.Command {
	root := &cobra.Command{Use: "atl", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("context", "", "")
	root.PersistentFlags().Bool("json", false, "")
	RegisterStoreFlags(root.PersistentFlags())
	root.AddCommand(NewAuthCommand())
	return root
}

// `atl auth refresh` drops the cached access token, so the next call has
// to go back to the token endpoint (spec §4.4's cache is exactly what
// would otherwise keep serving the old one for the rest of the hour).
func TestAuthRefreshForcesTheNextRotation(t *testing.T) {
	writeConfig(t, oauthConfig)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	var calls atomic.Int64
	fakeTokenEndpoint(t, &calls)

	st := openInsecureStore(t)
	if err := st.Set(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindRefresh), "refresh-0"); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindClientSecret), "s3cr3t-fixture"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, st, store.OAuthKey("acme", store.Fingerprint("client-1"), store.KindSiteBinding), "acme.atlassian.net")

	apply := func() string {
		target, err := resolveTarget(flagCmd(t, ""), product.Jira)
		if err != nil {
			t.Fatalf("resolveTarget: %v", err)
		}
		req, _ := http.NewRequest(http.MethodGet, target.BaseURL, nil)
		if err := target.Auth.Apply(req); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return req.Header.Get("Authorization")
	}

	if got := apply(); got != "Bearer access-1" {
		t.Fatalf("first call got %q", got)
	}

	root := newTestRoot()
	root.SetOut(&strings.Builder{})
	root.SetErr(&strings.Builder{})
	root.SetArgs([]string{"auth", "refresh", "acme"})
	if err := root.Execute(); err != nil {
		t.Fatalf("auth refresh: %v", err)
	}

	if got := apply(); got != "Bearer access-2" {
		t.Fatalf("after `auth refresh` the next call must rotate, got %q", got)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d token endpoint calls, want 2", n)
	}
}

// The config-derived half of contextKeys is what still finds an OAuth
// grant when the store's own enumeration is incomplete — a real backend
// property, which is why logout unions the two sources. The OAuth keys
// hang off the client id rather than the product list, so they have to be
// derived separately; without that, a live refresh token survives a
// logout on any store that cannot list.
func TestLogoutFindsTheOAuthGrantWithoutEnumeration(t *testing.T) {
	writeConfig(t, oauthConfig)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	inner := store.NewFake()
	fp := store.Fingerprint("client-1")
	for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		if err := inner.Set(store.OAuthKey("acme", fp, k), "value"); err != nil {
			t.Fatal(err)
		}
	}
	prev := openStore
	openStore = func(store.Selection) (store.Store, error) { return nonListingStore{inner}, nil }
	t.Cleanup(func() { openStore = prev })

	cmd := NewLogoutCommand()
	cmd.SetOut(&strings.Builder{})
	cmd.SetErr(&strings.Builder{})
	cmd.SetArgs([]string{"acme"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("logout: %v", err)
	}
	for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		if _, err := inner.Get(store.OAuthKey("acme", fp, k)); err == nil {
			t.Errorf("the OAuth %s survived a logout on a store that cannot enumerate", k)
		}
	}
}

// `atl context rename` re-keys the store because the context name is part
// of every key (spec §4.4b). An OAuth grant has a different key shape, and
// a rename that missed it would be a silent logout with a live refresh
// token stranded under a name no config knows.
func TestContextRenameCarriesTheOAuthGrantAcross(t *testing.T) {
	writeConfig(t, oauthConfig)
	t.Setenv("ATL_CONTEXT", "")
	fake := useFakeStore(t)
	fp := store.Fingerprint("client-1")
	for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		if err := fake.Set(store.OAuthKey("acme", fp, k), "value-"+string(k)); err != nil {
			t.Fatal(err)
		}
	}

	root := testRoot(t, NewContextCommand())
	if _, _, err := runCommand(t, root, "", "context", "rename", "acme", "prod"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	for _, k := range []store.Kind{store.KindRefresh, store.KindAccess, store.KindClientSecret} {
		got, err := fake.Get(store.OAuthKey("prod", fp, k))
		if err != nil {
			t.Errorf("the OAuth %s is unreachable under the new name: %v", k, err)
		} else if got != "value-"+string(k) {
			t.Errorf("the OAuth %s came across as %q", k, got)
		}
		if _, err := fake.Get(store.OAuthKey("acme", fp, k)); err == nil {
			t.Errorf("the OAuth %s is still readable under the old name", k)
		}
	}
}
