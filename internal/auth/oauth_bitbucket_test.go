package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// --- helpers -----------------------------------------------------------

// roundTripFunc adapts a function to http.RoundTripper so a test can
// intercept the outgoing request without a real network hop.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// bitbucketOAuthKey is the key shape the Bitbucket authenticator uses: one
// grant per context and consumer app (store.OAuthKey), exactly like the
// Atlassian 3LO one — the spec's grant-scoped layout is not provider
// specific (spec §4.4).
func bitbucketOAuthKey(kind store.Kind) string {
	return store.OAuthKey("acme", store.Fingerprint("bb-cid"), kind)
}

func seedBitbucketStore(t *testing.T, st store.Store, refresh, secret string) {
	t.Helper()
	if err := st.Set(bitbucketOAuthKey(store.KindRefresh), refresh); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(bitbucketOAuthKey(store.KindClientSecret), secret); err != nil {
		t.Fatal(err)
	}
}

// bitbucketTokenServer is a fake Bitbucket token endpoint. It checks that
// the client authenticated with HTTP Basic auth (not a JSON body, as
// Atlassian 3LO does) and rotates the refresh token on every use, exactly
// as https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/
// documents: "Once a refresh token has been used to issue a new access
// token, a new refresh token will be issued as part of the response. The
// existing refresh token will expire shortly after and should not be used
// again."
type bitbucketTokenServer struct {
	*httptest.Server
	calls  atomic.Int64
	mu     sync.Mutex
	valid  string
	serial int
}

func (ts *bitbucketTokenServer) tokenURL() string { return ts.Server.URL + "/site/oauth2/access_token" }

func newBitbucketTokenServer(t *testing.T, initialRefresh, wantClientID, wantSecret string) *bitbucketTokenServer {
	t.Helper()
	ts := &bitbucketTokenServer{valid: initialRefresh}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/site/oauth2/access_token" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		ts.calls.Add(1)

		user, pass, ok := r.BasicAuth()
		if !ok || user != wantClientID || pass != wantSecret {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"invalid_client","error_description":"Client authentication failed."}`)
			return
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"error":"invalid_request","error_description":"want form body, got %s"}`, ct)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// A grant carried in the JSON body (the Atlassian 3LO shape) must
		// never appear here as a form value: catches a copy-paste of the
		// wrong exchange function.
		if r.PostForm.Get("client_id") != "" || r.PostForm.Get("client_secret") != "" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"invalid_request","error_description":"client credentials must not be in the body"}`)
			return
		}

		ts.mu.Lock()
		defer ts.mu.Unlock()
		if r.PostForm.Get("grant_type") == "refresh_token" && r.PostForm.Get("refresh_token") != ts.valid {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"invalid_grant","error_description":"Invalid refresh_token"}`)
			return
		}
		ts.serial++
		ts.valid = fmt.Sprintf("bb-refresh-%d", ts.serial)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"bb-access-%d","refresh_token":%q,"expires_in":7200,"token_type":"bearer","scopes":"account repository"}`, ts.serial, ts.valid)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func applyOnceBitbucket(t *testing.T, a Authenticator) string {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.bitbucket.org/2.0/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return req.Header.Get("Authorization")
}

// --- tests ---------------------------------------------------------------

// TestBitbucketOAuthUsesOwnEndpoints is the test named in the task: the
// token request must go to bitbucket.org/site/oauth2/access_token, never to
// auth.atlassian.com. It fails behaviourally, not just at compile time: the
// fake transport below inspects the actual outgoing request's host and path
// and refuses anything that is not bitbucket.org, so a regression that
// pointed the default TokenURL at the Atlassian 3LO endpoint (or anywhere
// else) would make the exchange itself fail rather than merely disagree
// with a hard-coded expectation.
func TestBitbucketOAuthUsesOwnEndpoints(t *testing.T) {
	var gotHost, gotPath string
	var gotHosts []string
	transportFn := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotHost, gotPath = r.URL.Host, r.URL.Path
		gotHosts = append(gotHosts, r.URL.Host)
		if r.URL.Host == "auth.atlassian.com" {
			return nil, errors.New("must never contact auth.atlassian.com for a Bitbucket grant")
		}
		if r.URL.Host != "bitbucket.org" {
			return nil, fmt.Errorf("token request went to %q, want bitbucket.org", r.URL.Host)
		}
		if r.URL.Path != "/site/oauth2/access_token" {
			return nil, fmt.Errorf("token request path %q, want /site/oauth2/access_token", r.URL.Path)
		}
		user, pass, ok := r.BasicAuth()
		if !ok || user != "bb-cid" || pass != "s3cr3t-fixture" {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":"invalid_client"}`)),
			}, nil
		}
		body := `{"access_token":"bb-access-1","refresh_token":"bb-refresh-1","expires_in":7200,"token_type":"bearer"}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})

	st := store.NewFake()
	seedBitbucketStore(t, st, "bb-refresh-0", "s3cr3t-fixture")

	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context:  "acme",
		ClientID: "bb-cid",
		Store:    st,
		State:    &memState{},
		Lock:     (&countingLock{}).acquire,
		Client:   &http.Client{Transport: transportFn},
		// TokenURL deliberately left unset: the default must be
		// BitbucketTokenURL (bitbucket.org), not AtlassianTokenURL.
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnceBitbucket(t, a); got != "Bearer bb-access-1" {
		t.Fatalf("Authorization = %q, want the bearer access token", got)
	}
	if gotHost != "bitbucket.org" {
		t.Fatalf("token request went to host %q, want bitbucket.org", gotHost)
	}
	if gotPath != "/site/oauth2/access_token" {
		t.Fatalf("token request path %q, want /site/oauth2/access_token", gotPath)
	}
	for _, h := range gotHosts {
		if h == "auth.atlassian.com" {
			t.Fatal("a Bitbucket-OAuth token exchange must never contact auth.atlassian.com")
		}
	}

	// The endpoint constants themselves must differ from the Atlassian 3LO
	// ones, and must live on bitbucket.org (spec §2.1, brief).
	if BitbucketTokenURL == AtlassianTokenURL {
		t.Fatal("BitbucketTokenURL must not equal AtlassianTokenURL")
	}
	if !strings.HasPrefix(BitbucketTokenURL, "https://bitbucket.org/site/oauth2/access_token") {
		t.Fatalf("BitbucketTokenURL = %q", BitbucketTokenURL)
	}
	if !strings.HasPrefix(BitbucketAuthorizeURL, "https://bitbucket.org/site/oauth2/authorize") {
		t.Fatalf("BitbucketAuthorizeURL = %q", BitbucketAuthorizeURL)
	}
}

func TestBitbucketOAuthAppliesBearerAndKind(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	st := store.NewFake()
	seedBitbucketStore(t, st, "bb-refresh-0", "s3cr3t-fixture")
	lock := &countingLock{}
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: lock.acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind() != "bitbucket-oauth" {
		t.Fatalf("Kind() = %q, want bitbucket-oauth", a.Kind())
	}
	if got := applyOnceBitbucket(t, a); got != "Bearer bb-access-1" {
		t.Fatalf("Authorization = %q", got)
	}
}

// TestBitbucketOAuthAuthenticatesWithBasicAuthNotJSONBody pins the fact
// verified against
// https://developer.atlassian.com/cloud/bitbucket/oauth-2/ and
// https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/ :
// both document `curl -X POST -u "client_id:secret" ... -d grant_type=...`,
// i.e. HTTP Basic auth plus a form body — never client_id/client_secret as
// JSON, which is how Atlassian 3LO's exchange (oauth_atlassian.go) works.
// The fake server rejects anything else, so a regression that reused the
// JSON exchange would fail this test with invalid_client, not merely read
// wrong in a diff.
func TestBitbucketOAuthAuthenticatesWithBasicAuthNotJSONBody(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	st := store.NewFake()
	seedBitbucketStore(t, st, "bb-refresh-0", "s3cr3t-fixture")
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnceBitbucket(t, a); got != "Bearer bb-access-1" {
		t.Fatalf("Authorization = %q; the fake server only accepts Basic auth + form body", got)
	}
	if srv.calls.Load() != 1 {
		t.Fatalf("%d exchange calls, want 1", srv.calls.Load())
	}
}

func TestBitbucketOAuthSecondInvocationNoTokenEndpointCall(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	st := store.NewFake()
	seedBitbucketStore(t, st, "bb-refresh-0", "s3cr3t-fixture")
	state := &memState{}
	lock := &countingLock{}

	build := func() Authenticator {
		a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
			Context: "acme", ClientID: "bb-cid",
			Store: st, State: state, Lock: lock.acquire,
			Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	if got := applyOnceBitbucket(t, build()); got != "Bearer bb-access-1" {
		t.Fatalf("first invocation: %q", got)
	}
	if srv.calls.Load() != 1 || lock.n.Load() != 1 {
		t.Fatalf("first invocation made %d token calls and took the lock %d times, want 1 and 1", srv.calls.Load(), lock.n.Load())
	}
	if got := applyOnceBitbucket(t, build()); got != "Bearer bb-access-1" {
		t.Fatalf("second invocation must reuse the cached access token, got %q", got)
	}
	if n := srv.calls.Load(); n != 1 {
		t.Fatalf("%d token endpoint calls after two invocations, want exactly 1", n)
	}
	if n := lock.n.Load(); n != 1 {
		t.Fatalf("the lock was taken %d times, want 1: the cached path must not lock at all", n)
	}
}

func TestBitbucketOAuthExpiredAccessTokenRotatesAndPersistsBoth(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	st := store.NewFake()
	seedBitbucketStore(t, st, "bb-refresh-0", "s3cr3t-fixture")
	state := &memState{}
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)

	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: state, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	applyOnceBitbucket(t, a)

	if got, _ := st.Get(bitbucketOAuthKey(store.KindRefresh)); got != "bb-refresh-1" {
		t.Fatalf("the rotated refresh token must replace the old one, store holds %q", got)
	}
	if got, _ := st.Get(bitbucketOAuthKey(store.KindAccess)); got != "bb-access-1" {
		t.Fatalf("the access token must be cached in the store, store holds %q", got)
	}
	expiry, rotated, n := state.snapshot()
	// expires_in is 7200 in the fake server's response: two hours, the
	// documented Bitbucket access-token lifetime (spec §2.1, brief).
	if !expiry.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("recorded expiry %v, want now+2h", expiry)
	}
	if !rotated.Equal(now) {
		t.Fatalf("recorded rotation time %v, want %v", rotated, now)
	}
	if n != 1 {
		t.Fatalf("%d state writes, want 1", n)
	}
}

// TestBitbucketOAuthAccessTokenWithinSkewIsNotReused ports
// TestOAuthAccessTokenWithinSkewIsNotReused (oauth_atlassian_test.go) to
// this provider: a cached access token with less than accessTokenSkew left
// must be treated as unusable and refreshed, not handed out to expire
// mid-request. Without this test, dropping -accessTokenSkew from cached()'s
// comparisons compiles and every other Bitbucket test still passes.
func TestBitbucketOAuthAccessTokenWithinSkewIsNotReused(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	st := store.NewFake()
	seedBitbucketStore(t, st, "bb-refresh-0", "s3cr3t-fixture")
	if err := st.Set(bitbucketOAuthKey(store.KindAccess), "stale"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	// 30 seconds left: inside the 60-second skew, so it must not be used.
	state := &memState{expiry: now.Add(30 * time.Second)}
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: state, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnceBitbucket(t, a); got != "Bearer bb-access-1" {
		t.Fatalf("a token expiring inside the skew must be refreshed, got %q", got)
	}

	// And a token with more than the skew left is used as it is.
	srv2 := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	st2 := store.NewFake()
	seedBitbucketStore(t, st2, "bb-refresh-0", "s3cr3t-fixture")
	if err := st2.Set(bitbucketOAuthKey(store.KindAccess), "fresh"); err != nil {
		t.Fatal(err)
	}
	a2, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st2, State: &memState{expiry: now.Add(90 * time.Second)}, Lock: (&countingLock{}).acquire,
		Client: srv2.Client(), TokenURL: srv2.tokenURL(), Allowlist: loopbackAllowed,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnceBitbucket(t, a2); got != "Bearer fresh" {
		t.Fatalf("a token outside the skew must be reused, got %q", got)
	}
	if srv2.calls.Load() != 0 {
		t.Fatal("reusing a valid access token must not call the token endpoint")
	}
}

func TestBitbucketOAuthInvalidGrantIsExit4AndNamesTheWayBack(t *testing.T) {
	srv := newBitbucketTokenServer(t, "some-other-token", "bb-cid", "s3cr3t-fixture")
	st := store.NewFake()
	seedBitbucketStore(t, st, "stale-refresh", "s3cr3t-fixture")
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyErr := a.Apply(req)
	if applyErr == nil {
		t.Fatal("a rejected refresh token must fail the call")
	}
	if code := exitcode.From(applyErr); code != exitcode.Auth {
		t.Fatalf("invalid_grant mapped to exit %d, want 4", code)
	}
	// Fix round 3, NEW-3: this used to be the shared, hard-coded Atlassian
	// hint ("atl login --oauth"), which "atl login" alone would not have
	// caught — that string is a substring of both providers' commands and
	// discriminates nothing. A Bitbucket credential rejection must name
	// the command that actually reaches Bitbucket's own OAuth route.
	if !strings.Contains(applyErr.Error(), "atl login --oauth --product bitbucket") {
		t.Fatalf("a dead Bitbucket grant must name the Bitbucket re-login command, got %q", applyErr.Error())
	}
	if got, _ := st.Get(bitbucketOAuthKey(store.KindRefresh)); got != "stale-refresh" {
		t.Fatalf("a rejected exchange must not delete the stored refresh token, store holds %q", got)
	}
}

func TestBitbucketOAuthTokenEndpointUnreachableIsExit1NotExit4(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	url := srv.tokenURL()
	srv.Close()
	st := store.NewFake()
	seedBitbucketStore(t, st, "bb-refresh-0", "s3cr3t-fixture")
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: &http.Client{Timeout: 5 * time.Second}, TokenURL: url, Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyErr := a.Apply(req)
	if applyErr == nil {
		t.Fatal("an unreachable token endpoint must fail the call")
	}
	if code := exitcode.From(applyErr); code != exitcode.Error {
		t.Fatalf("a connectivity failure mapped to exit %d, want 1", code)
	}
}

// TestBitbucketOAuthMissingAndUnreadableCredentialsAreDifferentVerdicts
// mirrors TestOAuthMissingAndUnreadableCredentialsAreDifferentVerdicts for
// the Atlassian provider (Task 8's N-4 lesson): a genuinely absent refresh
// token is exit 4 ("run atl login"), but a keyring that merely refused to
// answer must not be reported as "not logged in" — that is exit 1, and the
// message must not claim the credential is gone.
func TestBitbucketOAuthMissingAndUnreadableCredentialsAreDifferentVerdicts(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")

	// Missing: exit 4, run atl login.
	st := store.NewFake()
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	missingErr := a.Apply(req)
	if code := exitcode.From(missingErr); code != exitcode.Auth {
		t.Fatalf("a missing refresh token is exit %d, want 4", code)
	}
	// Fix round 2, N-5(a): the corrected I-2 message has zero regression
	// protection without this — reverting it to the old, nonexistent
	// `--oauth --bitbucket` flag leaves every other assertion in this test
	// green.
	// Checked as a set of flags rather than as one contiguous string:
	// the command now also carries --context (final review X-9), and a
	// substring match on the old adjacency would break on any further
	// flag added between them while proving nothing extra.
	if !namesBitbucketOAuthRoute(missingErr.Error()) {
		t.Fatalf("a missing refresh token must name the real flag combination, got %q", missingErr.Error())
	}

	// Unreadable: exit 1, and the message must not claim the credential is
	// gone.
	base := store.NewFake()
	seedBitbucketStore(t, base, "bb-refresh-0", "s3cr3t-fixture")
	broken := &failingStore{Store: base, getErr: map[string]error{
		bitbucketOAuthKey(store.KindRefresh): errors.New("keyring is locked"),
	}}
	a2, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: broken, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	readErr := a2.Apply(req2)
	if code := exitcode.From(readErr); code != exitcode.Error {
		t.Fatalf("an unreadable store is exit %d, want 1", code)
	}
	if strings.Contains(readErr.Error(), "no Bitbucket refresh token stored") {
		t.Fatalf("an unreadable store must not be reported as a missing credential: %q", readErr.Error())
	}
}

// TestNewBitbucketOAuthWithoutClientIDNamesTheRealFlagCombination is fix
// round 2's N-5(a) regression test for the message NewBitbucketOAuth
// itself returns (as opposed to mustGet's, pinned above and below): I-2
// corrected this string in fix round 1, but nothing asserted its content,
// so reverting `--oauth --product bitbucket` back to the old, nonexistent
// `--oauth --bitbucket` flag would have gone unnoticed.
func TestNewBitbucketOAuthWithoutClientIDNamesTheRealFlagCombination(t *testing.T) {
	_, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "",
		Store: store.NewFake(), Lock: (&countingLock{}).acquire,
	})
	if err == nil {
		t.Fatal("a missing client id must be rejected")
	}
	if code := exitcode.From(err); code != exitcode.Auth {
		t.Fatalf("exit %d, want 4", code)
	}
	if !namesBitbucketOAuthRoute(err.Error()) {
		t.Fatalf("the message must name the real flag combination, got %q", err.Error())
	}
}

// TestBitbucketOAuthMustGetMessagesNameTheRealFlagCombination is fix round
// 2's N-5(a) regression test for mustGet's "empty" and "not found"
// messages specifically (as opposed to the exit code, which
// TestBitbucketOAuthMissingAndUnreadableCredentialsAreDifferentVerdicts
// already covers).
func TestBitbucketOAuthMustGetMessagesNameTheRealFlagCombination(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")

	// Not found: mustGet's store.ErrNotFound branch.
	st := store.NewFake()
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	notFoundErr := a.Apply(req)
	if !namesBitbucketOAuthRoute(notFoundErr.Error()) {
		t.Fatalf("mustGet's not-found message must name the real flag combination, got %q", notFoundErr.Error())
	}

	// Empty: mustGet's err==nil-but-value-is-empty branch.
	st2 := store.NewFake()
	if err := st2.Set(bitbucketOAuthKey(store.KindRefresh), ""); err != nil {
		t.Fatal(err)
	}
	a2, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st2, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	emptyErr := a2.Apply(req2)
	if !namesBitbucketOAuthRoute(emptyErr.Error()) {
		t.Fatalf("mustGet's empty-value message must name the real flag combination, got %q", emptyErr.Error())
	}
}

// TestBitbucketOAuthRefreshTokenStoreFailureNamesTheRenewPath is fix round
// 2's N-5(a) regression test for persist's fourth corrected message: when
// the token endpoint issues a new refresh token but the store rejects it,
// the old refresh token is already disabled (rotate-on-use, spec §2.1), so
// the message points at --renew rather than a fresh --oauth login — the
// context is already logged in, and re-registering the same app gains
// nothing.
func TestBitbucketOAuthRefreshTokenStoreFailureNamesTheRenewPath(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	base := store.NewFake()
	seedBitbucketStore(t, base, "bb-refresh-0", "s3cr3t-fixture")
	st := &failingStore{Store: base, setErr: map[string]error{
		bitbucketOAuthKey(store.KindRefresh): errors.New("keyring is full"),
	}}
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyErr := a.Apply(req)
	if applyErr == nil {
		t.Fatal("a refresh token the store refuses to hold must fail the call")
	}
	if code := exitcode.From(applyErr); code != exitcode.Error {
		t.Fatalf("exit %d, want 1: a store failure is not an authentication verdict", code)
	}
	// The full command, not the "atl login --renew --context acme" prefix
	// this test asserted before fix round 4: that prefix is a substring of
	// both the correct hint and the wrong one, which is precisely how the
	// wrong one shipped. On a mixed context (Jira 3LO + Bitbucket OAuth)
	// the bare form renews Atlassian and leaves the just-disabled Bitbucket
	// refresh token dead, so --product bitbucket is load-bearing (R3-2).
	if !strings.Contains(applyErr.Error(), "atl login --renew --context acme --product bitbucket") {
		t.Fatalf("the message must name the Bitbucket-selecting --renew command, got %q", applyErr.Error())
	}
}

// TestBitbucketOAuthAccessTokenTooBigDegradesToMemoryOnly is the V-1
// fallback (spec §9, §2.5, §4.4) for the Bitbucket provider: if the access
// token does not fit the keyring's blob limit, atl keeps it in process
// memory only and the recorded expiry is cleared so no other process trusts
// a cache that is not there. The rotation itself must still succeed.
func TestBitbucketOAuthAccessTokenTooBigDegradesToMemoryOnly(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	base := store.NewFake()
	seedBitbucketStore(t, base, "bb-refresh-0", "s3cr3t-fixture")
	st := &failingStore{Store: base, setErr: map[string]error{
		bitbucketOAuthKey(store.KindAccess): store.ErrTooBig,
	}}
	state := &memState{}
	var warn strings.Builder
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)

	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: state, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		Now: func() time.Time { return now }, Stderr: &warn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnceBitbucket(t, a); got != "Bearer bb-access-1" {
		t.Fatalf("the rotation must still succeed, got %q", got)
	}
	// Same process: the in-memory cache still spares a second exchange.
	if got := applyOnceBitbucket(t, a); got != "Bearer bb-access-1" || srv.calls.Load() != 1 {
		t.Fatalf("the memory cache must still work in-process; header %q, %d calls", got, srv.calls.Load())
	}
	expiry, rotated, _ := state.snapshot()
	if !expiry.IsZero() {
		t.Fatalf("no access token was cached, so the recorded expiry must be cleared, got %v", expiry)
	}
	if !rotated.Equal(now) {
		t.Fatal("the rotation itself must still be recorded")
	}
	if !strings.Contains(warn.String(), "could not be cached") {
		t.Fatalf("the degradation must be visible on stderr, got %q", warn.String())
	}
	if got, _ := base.Get(bitbucketOAuthKey(store.KindRefresh)); got != "bb-refresh-1" {
		t.Fatalf("the new refresh token must still be persisted, got %q", got)
	}
	st.deleteMu.Lock()
	deletes := append([]string(nil), st.deletes...)
	st.deleteMu.Unlock()
	if len(deletes) != 1 || deletes[0] != bitbucketOAuthKey(store.KindAccess) {
		t.Fatalf("deletes were %v, want only the access key", deletes)
	}
}

func TestBitbucketOAuthMissingCredentialIsExit4(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	st := store.NewFake()
	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	missingErr := a.Apply(req)
	if code := exitcode.From(missingErr); code != exitcode.Auth {
		t.Fatalf("a missing refresh token is exit %d, want 4", code)
	}
}

// The token exchange puts the client secret in the Basic-auth header and the
// refresh token in the form body, neither of which internal/transport's own
// header-based check inspects the way it would an Authorization: Bearer
// header on a normal API call. Without this guard, a token URL pointing
// anywhere would still receive them.
func TestBitbucketOAuthTokenEndpointHostIsCheckedAgainstTheAllowlist(t *testing.T) {
	srv := newBitbucketTokenServer(t, "bb-refresh-0", "bb-cid", "s3cr3t-fixture")
	st := store.NewFake()
	seedBitbucketStore(t, st, "bb-refresh-0", "s3cr3t-fixture")

	a, err := NewBitbucketOAuth(BitbucketOAuthOptions{
		Context: "acme", ClientID: "bb-cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(),
		Allowlist: transport.Allowlist{}, // fixed list only: 127.0.0.1 test server is off it
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyErr := a.Apply(req)
	if applyErr == nil {
		t.Fatal("an off-allowlist token endpoint must not receive the client secret")
	}
	if code := exitcode.From(applyErr); code != exitcode.Error {
		t.Fatalf("exit %d, want 1", code)
	}
	if n := srv.calls.Load(); n != 0 {
		t.Fatalf("%d requests reached the endpoint, want 0: the check must happen before anything is sent", n)
	}
	if !strings.Contains(applyErr.Error(), "allowlist") {
		t.Fatalf("got %q", applyErr.Error())
	}
}

func TestBuildBitbucketAuthorizeURLCarriesTheRequiredParameters(t *testing.T) {
	got := BuildBitbucketAuthorizeURL("", "client-1", []string{"repository", "pullrequest"}, "http://localhost:8976/callback", "st4te")
	for _, want := range []string{
		"https://bitbucket.org/site/oauth2/authorize?",
		"client_id=client-1",
		"response_type=code",
		"scope=repository+pullrequest",
		"redirect_uri=http%3A%2F%2Flocalhost%3A8976%2Fcallback",
		"state=st4te",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("authorize URL %q is missing %q", got, want)
		}
	}
	// Bitbucket has no "audience" parameter — that is an Atlassian 3LO
	// concept (AtlassianAudience, oauth_atlassian.go) that does not apply
	// here; asserting its absence keeps this from silently degrading into
	// a copy of AuthorizeURL.
	if strings.Contains(got, "audience") {
		t.Fatalf("Bitbucket authorize URL must not carry an audience parameter, got %q", got)
	}
}

func TestExchangeBitbucketAuthorizationCode(t *testing.T) {
	srv := newBitbucketTokenServer(t, "", "bb-cid", "s3cr3t-fixture")
	res, err := ExchangeBitbucketAuthorizationCode(context.Background(), srv.Client(), srv.tokenURL(), transport.Allowlist{SiteHost: "127.0.0.1"}, "bb-cid", "s3cr3t-fixture", "the-code", "http://localhost:8976/callback")
	if err != nil {
		t.Fatal(err)
	}
	if res.AccessToken != "bb-access-1" {
		t.Fatalf("AccessToken = %q", res.AccessToken)
	}
	if res.RefreshToken != "bb-refresh-1" {
		t.Fatalf("RefreshToken = %q", res.RefreshToken)
	}
	if res.ExpiresIn != 7200 {
		t.Fatalf("ExpiresIn = %d, want 7200 (spec §2.1: two hours)", res.ExpiresIn)
	}
}

// namesBitbucketOAuthRoute reports whether msg advises a login that
// actually reaches Bitbucket's OAuth flow: --oauth alone is Atlassian 3LO,
// which can never re-authorise a Bitbucket consumer, so --product bitbucket
// has to be there too. Checked as flags rather than as one fixed string so
// the assertion survives --context being added between them (final review
// X-9) without weakening.
func namesBitbucketOAuthRoute(msg string) bool {
	return strings.Contains(msg, "atl login ") &&
		strings.Contains(msg, "--oauth") &&
		strings.Contains(msg, "--product bitbucket")
}
