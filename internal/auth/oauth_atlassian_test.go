package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/config"
	"github.com/visterion/atlassian-cli/internal/critical"
	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// loopbackAllowed lets the token exchange reach the httptest servers in
// this file. Production passes no allowlist at all, which means the fixed
// list from internal/transport (auth.atlassian.com and friends) — see
// TestOAuthTokenEndpointHostIsCheckedAgainstTheAllowlist for the guard
// that keeps that from being bypassable.
var loopbackAllowed = transport.Allowlist{SiteHost: "127.0.0.1"}

// --- helpers ---------------------------------------------------------------

// memState is the in-process stand-in for the config file's
// access_token_expires_at / last_rotation_at pair.
type memState struct {
	mu       sync.Mutex
	expiry   time.Time
	rotated  time.Time
	records  int
	readErr  error
	writeErr error
}

func (s *memState) AccessExpiry() (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiry, s.readErr
}

func (s *memState) Record(expiry, rotated time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return s.writeErr
	}
	s.expiry, s.rotated, s.records = expiry, rotated, s.records+1
	return nil
}

func (s *memState) snapshot() (time.Time, time.Time, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiry, s.rotated, s.records
}

// failingStore wraps a store and fails a chosen key, so the V-1 fallback
// and the "a read failure is not an absence" rule can both be exercised.
type failingStore struct {
	store.Store
	setErr   map[string]error
	getErr   map[string]error
	deletes  []string
	deleteMu sync.Mutex
}

func (f *failingStore) Set(k, v string) error {
	if err, ok := f.setErr[k]; ok {
		return err
	}
	return f.Store.Set(k, v)
}

func (f *failingStore) Get(k string) (string, error) {
	if err, ok := f.getErr[k]; ok {
		return "", err
	}
	return f.Store.Get(k)
}

func (f *failingStore) Delete(k string) error {
	f.deleteMu.Lock()
	f.deletes = append(f.deletes, k)
	f.deleteMu.Unlock()
	return f.Store.Delete(k)
}

// tokenServer is a fake Atlassian token endpoint that rotates its refresh
// token exactly the way Atlassian documents: every redemption issues a new
// one and disables the old.
type tokenServer struct {
	*httptest.Server
	calls  atomic.Int64
	mu     sync.Mutex
	valid  string // the only refresh token currently accepted
	serial int
	delay  time.Duration
	hook   func()
}

func (ts *tokenServer) tokenURL() string { return ts.Server.URL + "/token" }

func newTokenServer(t *testing.T, initialRefresh string) *tokenServer {
	t.Helper()
	ts := &tokenServer{valid: initialRefresh}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only POSTs to /token count as exchanges. The path is not
		// decoration: this suite runs on a machine where something
		// occasionally probes freshly opened localhost ports with a bare
		// "GET /", and counting that as a token exchange made
		// TestRefreshRotationTwoProcessesRace fail about one run in five
		// for a reason that had nothing to do with the code under test.
		// Anything else is reported rather than silently ignored, so a
		// genuinely misdirected request from atl cannot hide here either.
		if r.URL.Path != "/token" || r.Method != http.MethodPost {
			fmt.Printf("stray request to the fake token endpoint: %s %s\n", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		ts.calls.Add(1)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if ts.hook != nil {
			ts.hook()
		}
		if ts.delay > 0 {
			time.Sleep(ts.delay)
		}
		ts.mu.Lock()
		defer ts.mu.Unlock()
		if body["grant_type"] == "refresh_token" && body["refresh_token"] != ts.valid {
			// This is what Atlassian answers for a re-used, already
			// rotated refresh token outside the leeway.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"invalid_grant","error_description":"Unknown or invalid refresh token."}`)
			return
		}
		ts.serial++
		ts.valid = fmt.Sprintf("refresh-%d", ts.serial)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"access-%d","refresh_token":%q,"expires_in":3600,"token_type":"Bearer","scope":"read:jira-work offline_access"}`, ts.serial, ts.valid)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// noopLock is a lock that records how often it was taken. The rotation
// path must take it and the cached path must not.
type countingLock struct {
	n   atomic.Int64
	err error
}

func (l *countingLock) acquire() (func(), error) {
	if l.err != nil {
		return nil, l.err
	}
	l.n.Add(1)
	return func() {}, nil
}

// oauthKey is the key shape the authenticator uses: one grant per context
// and app, shared by every product it covers (store.OAuthKey). "cid" is the
// client id every test in this file logs in with.
func oauthKey(kind store.Kind) string {
	return store.OAuthKey("acme", store.Fingerprint("cid"), kind)
}

func seedStore(t *testing.T, st store.Store, ctxName, prod, refresh, secret string) {
	t.Helper()
	if err := st.Set(oauthKey(store.KindRefresh), refresh); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(oauthKey(store.KindClientSecret), secret); err != nil {
		t.Fatal(err)
	}
}

func applyOnce(t *testing.T, a Authenticator) string {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.atlassian.com/ex/jira/cid/rest/api/3/myself", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(req); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return req.Header.Get("Authorization")
}

// --- tests -----------------------------------------------------------------

func TestOAuthAppliesBearerAndKind(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	lock := &countingLock{}
	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st, State: &memState{}, Lock: lock.acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind() != "atlassian-oauth" {
		t.Fatalf("Kind() = %q", a.Kind())
	}
	if got := applyOnce(t, a); got != "Bearer access-1" {
		t.Fatalf("Authorization = %q, want the bearer access token", got)
	}
}

// TestOAuthSecondInvocationNoTokenEndpointCall is spec §7 P1 test 10. The
// second *invocation* — a fresh authenticator over the same store and the
// same recorded expiry, i.e. what a second `atl` process sees — must reach
// neither the token endpoint nor the lock.
func TestOAuthSecondInvocationNoTokenEndpointCall(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	state := &memState{}
	lock := &countingLock{}

	build := func() Authenticator {
		a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
			Context: "acme", Product: "jira", ClientID: "cid",
			Store: st, State: state, Lock: lock.acquire,
			Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	if got := applyOnce(t, build()); got != "Bearer access-1" {
		t.Fatalf("first invocation: %q", got)
	}
	if srv.calls.Load() != 1 || lock.n.Load() != 1 {
		t.Fatalf("first invocation made %d token calls and took the lock %d times, want 1 and 1", srv.calls.Load(), lock.n.Load())
	}

	// Second invocation: everything it needs is already cached.
	if got := applyOnce(t, build()); got != "Bearer access-1" {
		t.Fatalf("second invocation must reuse the cached access token, got %q", got)
	}
	if n := srv.calls.Load(); n != 1 {
		t.Fatalf("%d token endpoint calls after two invocations, want exactly 1: the access token cache is what keeps 50 invocations from being 50 rotations", n)
	}
	if n := lock.n.Load(); n != 1 {
		t.Fatalf("the lock was taken %d times, want 1: the cached path must not lock at all", n)
	}
}

func TestOAuthExpiredAccessTokenRotatesAndPersistsBoth(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	state := &memState{}
	lock := &countingLock{}
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)

	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st, State: state, Lock: lock.acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	applyOnce(t, a)

	if got, _ := st.Get(oauthKey(store.KindRefresh)); got != "refresh-1" {
		t.Fatalf("the rotated refresh token must replace the old one, store holds %q", got)
	}
	if got, _ := st.Get(oauthKey(store.KindAccess)); got != "access-1" {
		t.Fatalf("the access token must be cached in the store, store holds %q", got)
	}
	expiry, rotated, n := state.snapshot()
	if !expiry.Equal(now.Add(time.Hour)) {
		t.Fatalf("recorded expiry %v, want now+expires_in", expiry)
	}
	if !rotated.Equal(now) {
		t.Fatalf("recorded rotation time %v, want %v", rotated, now)
	}
	if n != 1 {
		t.Fatalf("%d state writes, want 1", n)
	}
}

// The skew is the difference between "still valid" and "about to expire in
// the middle of the request we are signing".
func TestOAuthAccessTokenWithinSkewIsNotReused(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	if err := st.Set(oauthKey(store.KindAccess), "stale"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	// 30 seconds left: inside the 60-second skew, so it must not be used.
	state := &memState{expiry: now.Add(30 * time.Second)}
	lock := &countingLock{}
	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st, State: state, Lock: lock.acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnce(t, a); got != "Bearer access-1" {
		t.Fatalf("a token expiring inside the skew must be refreshed, got %q", got)
	}

	// And a token with more than the skew left is used as it is.
	srv2 := newTokenServer(t, "refresh-0")
	st2 := store.NewFake()
	seedStore(t, st2, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	if err := st2.Set(oauthKey(store.KindAccess), "fresh"); err != nil {
		t.Fatal(err)
	}
	a2, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st2, State: &memState{expiry: now.Add(90 * time.Second)}, Lock: (&countingLock{}).acquire,
		Client: srv2.Client(), TokenURL: srv2.tokenURL(), Allowlist: loopbackAllowed,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnce(t, a2); got != "Bearer fresh" {
		t.Fatalf("a token outside the skew must be reused, got %q", got)
	}
	if srv2.calls.Load() != 0 {
		t.Fatal("reusing a valid access token must not call the token endpoint")
	}
}

func TestRefreshRotationLockTimeoutExitIs1(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	lock := &countingLock{err: errors.New("another atl process is holding the credential lock; timed out after 15s")}

	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st, State: &memState{}, Lock: lock.acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyErr := a.Apply(req)
	if applyErr == nil {
		t.Fatal("a lock timeout must fail the call")
	}
	if code := exitcode.From(applyErr); code != exitcode.Error {
		t.Fatalf("lock timeout mapped to exit %d, want 1: exit 4 would make a script run `atl login` and start a browser flow for a transient collision (spec §3.4)", code)
	}
	if srv.calls.Load() != 0 {
		t.Fatal("no exchange may happen without the lock")
	}
}

func TestOAuthInvalidGrantIsExit4AndNamesTheWayBack(t *testing.T) {
	srv := newTokenServer(t, "some-other-token")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "stale-refresh", "s3cr3t-fixture")
	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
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
	// Atlassian answers 403 here, Bitbucket 400: the "error" field is the
	// only reliable signal (spec §6 rule 2).
	if code := exitcode.From(applyErr); code != exitcode.Auth {
		t.Fatalf("invalid_grant mapped to exit %d, want 4", code)
	}
	if !strings.Contains(applyErr.Error(), "atl login --oauth") {
		t.Fatalf("a dead grant must name the way back, got %q", applyErr.Error())
	}
	// Fix round 3, NEW-3: the Atlassian hint must be exactly the
	// Atlassian command, not the Bitbucket one accidentally threaded
	// through parseTokenExchangeResponse's shared reloginHint parameter —
	// "atl login --oauth" alone is a substring of both, so it does not by
	// itself prove the right one was used.
	if strings.Contains(applyErr.Error(), "--product bitbucket") {
		t.Fatalf("a dead Atlassian 3LO grant must not point at the Bitbucket re-login command, got %q", applyErr.Error())
	}
	// The old refresh token must still be there: nothing was learned that
	// justifies destroying it, and a keyring the user can still export is
	// better than an empty one.
	if got, _ := st.Get(oauthKey(store.KindRefresh)); got != "stale-refresh" {
		t.Fatalf("a rejected exchange must not delete the stored refresh token, store holds %q", got)
	}
}

func TestOAuthTokenEndpointUnreachableIsExit1NotExit4(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	url := srv.tokenURL()
	srv.Close() // nothing is listening any more
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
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
		t.Fatalf("a connectivity failure mapped to exit %d, want 1: nothing was learned about the credential", code)
	}
}

func TestOAuthMissingAndUnreadableCredentialsAreDifferentVerdicts(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")

	// Missing: exit 4, run atl login.
	st := store.NewFake()
	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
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

	// Unreadable: exit 1 and a message that does not claim the credential
	// is gone. Reporting a locked keyring as "not logged in" is the Task 8
	// mistake this rule exists to prevent.
	base := store.NewFake()
	seedStore(t, base, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	broken := &failingStore{Store: base, getErr: map[string]error{
		oauthKey(store.KindRefresh): errors.New("keyring is locked"),
	}}
	a2, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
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
	if strings.Contains(readErr.Error(), "no refresh token stored") {
		t.Fatalf("an unreadable store must not be reported as a missing credential: %q", readErr.Error())
	}
}

// TestOAuthRefreshTokenStoreFailureNamesTheContextAndProduct is fix round
// 5's NEW-6 regression test, the Atlassian counterpart of
// TestBitbucketOAuthRefreshTokenStoreFailureNamesTheRenewPath. The message
// used to say `atl login --oauth --renew` with no --context, although
// a.opts.Context is right here: on a machine with several contexts that
// renews whichever one happens to be current, and on a context serving two
// OAuth systems (spec line 424) it does not say which grant it means.
func TestOAuthRefreshTokenStoreFailureNamesTheContextAndProduct(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	base := store.NewFake()
	seedStore(t, base, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	st := &failingStore{Store: base, setErr: map[string]error{
		oauthKey(store.KindRefresh): errors.New("keyring is full"),
	}}
	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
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
	if !strings.Contains(applyErr.Error(), "atl login --renew --context acme --product jira") {
		t.Fatalf("the way back must name the context and the product whose grant just rotated, got %q", applyErr.Error())
	}
}

// V-1's documented fallback: if the access token does not fit the keyring
// blob limit, it is kept in process memory and every invocation rotates.
// The rotation itself must still succeed — the alternative would be a CLI
// that cannot authenticate at all on Windows.
func TestOAuthAccessTokenTooBigDegradesToMemoryOnly(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	base := store.NewFake()
	seedStore(t, base, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	st := &failingStore{Store: base, setErr: map[string]error{
		oauthKey(store.KindAccess): store.ErrTooBig,
	}}
	state := &memState{}
	var warn strings.Builder
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)

	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st, State: state, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		Now: func() time.Time { return now }, Stderr: &warn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnce(t, a); got != "Bearer access-1" {
		t.Fatalf("the rotation must still succeed, got %q", got)
	}
	// Same process: the in-memory cache still spares a second exchange.
	if got := applyOnce(t, a); got != "Bearer access-1" || srv.calls.Load() != 1 {
		t.Fatalf("the memory cache must still work in-process; header %q, %d calls", got, srv.calls.Load())
	}
	expiry, rotated, _ := state.snapshot()
	if !expiry.IsZero() {
		t.Fatalf("no access token was cached, so the recorded expiry must be cleared, got %v: another process would otherwise trust a cache that is not there", expiry)
	}
	if !rotated.Equal(now) {
		t.Fatal("the rotation itself must still be recorded")
	}
	if !strings.Contains(warn.String(), "could not be cached") {
		t.Fatalf("the degradation must be visible on stderr, got %q", warn.String())
	}
	if got, _ := base.Get(oauthKey(store.KindRefresh)); got != "refresh-1" {
		t.Fatalf("the new refresh token must still be persisted, got %q", got)
	}
	// The stale access entry is removed so the store and the recorded
	// expiry cannot disagree. Only the access key: the refresh token was
	// just written and must never be touched on an error path.
	st.deleteMu.Lock()
	deletes := append([]string(nil), st.deletes...)
	st.deleteMu.Unlock()
	if len(deletes) != 1 || deletes[0] != oauthKey(store.KindAccess) {
		t.Fatalf("deletes were %v, want only the access key", deletes)
	}
}

// A config file that cannot be read tells us nothing about whether a
// cached access token is still valid, so the safe answer is to rotate —
// never to fail, and never to treat the unknown as "still valid".
func TestOAuthUnreadableStateRotatesRatherThanFailing(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	if err := st.Set(oauthKey(store.KindAccess), "unusable"); err != nil {
		t.Fatal(err)
	}
	state := &memState{readErr: errors.New("config.yml is unreadable")}
	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st, State: state, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnce(t, a); got != "Bearer access-1" {
		t.Fatalf("got %q, want a fresh rotation", got)
	}
}

// TestSigintDuringRotationDeferred (spec §7 P1 test 55). The signal is
// delivered while the token endpoint is answering — the exact gap in which
// the old refresh token is already disabled and the new one exists only in
// memory.
func TestSigintDuringRotationDeferred(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	state := &memState{}

	var mu sync.Mutex
	cancelledAt := -1 // sequence number at which the cancellation ran
	seq := 0
	next := func() int {
		mu.Lock()
		defer mu.Unlock()
		seq++
		return seq
	}
	var notice strings.Builder

	srv.hook = func() {
		// Stand-in for the SIGINT that internal/cli's handler turns into
		// exactly this call (see internal/cli/root.go, escalateOnSignal).
		deferred := critical.Interrupt(func() {
			mu.Lock()
			cancelledAt = seq
			mu.Unlock()
		}, &notice)
		if !deferred {
			t.Error("a signal arriving mid-exchange must be deferred, not applied")
		}
	}

	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st, State: state, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := applyOnce(t, a); got != "Bearer access-1" {
		t.Fatalf("the rotation must complete despite the signal, got %q", got)
	}
	persistedAt := next()

	if got, _ := st.Get(oauthKey(store.KindRefresh)); got != "refresh-1" {
		t.Fatalf("the new refresh token must have been written, store holds %q", got)
	}
	mu.Lock()
	got := cancelledAt
	mu.Unlock()
	if got == -1 {
		t.Fatal("the deferred cancellation must still run once the window closes")
	}
	if got >= persistedAt {
		t.Fatalf("the cancellation ran at %d, after the persist marker %d: it must be released only when the write-back is done", got, persistedAt)
	}
	if !strings.Contains(notice.String(), "interrupt again") {
		t.Fatalf("the deferral must be announced, got %q", notice.String())
	}
}

func TestEnsureOfflineAccessAndGrantLapse(t *testing.T) {
	got := EnsureOfflineAccess([]string{"read:jira-work"})
	if len(got) != 2 || got[1] != OfflineAccessScope {
		t.Fatalf("offline_access must be added, got %v: without it Atlassian issues no refresh token at all", got)
	}
	if again := EnsureOfflineAccess(got); len(again) != 2 {
		t.Fatalf("offline_access must not be added twice, got %v", again)
	}
	base := time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC)
	if want := base.AddDate(0, 0, 90); !GrantLapsesAt(base).Equal(want) {
		t.Fatalf("GrantLapsesAt = %v, want %v", GrantLapsesAt(base), want)
	}
}

func TestAuthorizeURLCarriesTheRequiredParameters(t *testing.T) {
	got := AuthorizeURL("", "client-1", []string{"read:jira-work", OfflineAccessScope}, "http://localhost:8976/callback", "st4te")
	for _, want := range []string{
		"https://auth.atlassian.com/authorize?",
		"audience=api.atlassian.com",
		"client_id=client-1",
		"scope=read%3Ajira-work+offline_access",
		"redirect_uri=http%3A%2F%2Flocalhost%3A8976%2Fcallback",
		"state=st4te",
		"response_type=code",
		"prompt=consent",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("authorize URL %q is missing %q", got, want)
		}
	}
}

// --- multi-process rotation ------------------------------------------------

// fileState is the OAuthState the race children share: a JSON file next to
// the lock, standing in for the config file's access_token_expires_at.
type fileState struct{ path string }

func (f fileState) AccessExpiry() (time.Time, error) {
	raw, err := os.ReadFile(f.path)
	if os.IsNotExist(err) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	var v struct{ Expiry, Rotated time.Time }
	if err := json.Unmarshal(raw, &v); err != nil {
		return time.Time{}, err
	}
	return v.Expiry, nil
}

func (f fileState) Record(expiry, rotated time.Time) error {
	raw, err := json.Marshal(struct{ Expiry, Rotated time.Time }{expiry, rotated})
	if err != nil {
		return err
	}
	return os.WriteFile(f.path, raw, 0o600)
}

// TestRefreshRotationTwoProcessesRace is spec §7 P1 test 23, and it needs
// real processes: the lock it exercises is a file lock whose whole purpose
// is to serialise *separate* atl invocations. Two goroutines would share
// the process's own view of the lock and prove nothing.
//
// Exactly one of the two children may redeem the refresh token; the other
// must wait, re-read the store, and use what the winner wrote. Two
// redemptions outside Atlassian's 10-minute leeway are what revokes the
// entire grant (spec §2.1, §4.6).
func TestRefreshRotationTwoProcessesRace(t *testing.T) {
	if os.Getenv("ATL_TEST_ROTATE_CHILD") != "" {
		t.Skip("child process runs the rotation instead")
	}
	dir := t.TempDir()
	srv := newTokenServer(t, "refresh-0")
	// Wide enough that the second child is certainly waiting on the lock
	// while the first is mid-exchange.
	srv.delay = 500 * time.Millisecond

	st, err := store.Open(store.Selection{Mode: "insecure", Path: filepath.Join(dir, "creds.json")})
	if err != nil {
		t.Fatal(err)
	}
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")

	var wg sync.WaitGroup
	out := make([]string, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run", "TestRotateChildHelper", "-test.v=false")
			cmd.Env = append(os.Environ(),
				"ATL_TEST_ROTATE_CHILD=1",
				"ATL_TEST_ROTATE_DIR="+dir,
				"ATL_TEST_ROTATE_TOKEN_URL="+srv.tokenURL(),
			)
			raw, err := cmd.CombinedOutput()
			out[i], errs[i] = string(raw), err
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("child %d failed: %v\n%s", i, err, out[i])
		}
	}
	if n := srv.calls.Load(); n != 1 {
		t.Fatalf("%d token endpoint calls, want exactly 1: the second process must re-read the store under the lock and find the refresh already done\n%s\n%s", n, out[0], out[1])
	}
	for i, o := range out {
		if !strings.Contains(o, "TOKEN=access-1") {
			t.Fatalf("child %d did not end up with the rotated access token: %s", i, o)
		}
	}
	// The store must hold the *new* refresh token exactly once; a second
	// redemption would have produced refresh-2 here.
	if got, _ := st.Get(oauthKey(store.KindRefresh)); got != "refresh-1" {
		t.Fatalf("store holds refresh token %q, want refresh-1", got)
	}
}

// TestRotateChildHelper is the child half of the race above: one real
// process doing one real rotation against the shared file store and the
// shared file lock. It is inert unless ATL_TEST_ROTATE_CHILD is set.
func TestRotateChildHelper(t *testing.T) {
	if os.Getenv("ATL_TEST_ROTATE_CHILD") == "" {
		t.Skip("helper for TestRefreshRotationTwoProcessesRace")
	}
	dir := os.Getenv("ATL_TEST_ROTATE_DIR")
	st, err := store.Open(store.Selection{Mode: "insecure", Path: filepath.Join(dir, "creds.json")})
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st,
		State: fileState{path: filepath.Join(dir, "state.json")},
		Lock: func() (func(), error) {
			return config.LockTimeout(dir, 20*time.Second)
		},
		Client:    &http.Client{Timeout: 20 * time.Second},
		Allowlist: loopbackAllowed,
		TokenURL:  os.Getenv("ATL_TEST_ROTATE_TOKEN_URL"),
		Stderr:    os.Stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(req); err != nil {
		t.Fatalf("child rotation: %v", err)
	}
	fmt.Printf("TOKEN=%s\n", strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
}

// C-1: one 3LO grant, two products. The grant belongs to the user and the
// app, not to Jira or Confluence, so after Jira has rotated, Confluence
// must find the rotated token and exchange nothing. Under the old
// product-scoped key shape the Confluence key still held the token Jira
// had just deactivated, and redeeming it outside Atlassian's ten-minute
// leeway is what revokes the whole grant.
func TestOneGrantSharedByTwoProductsRotatesOnce(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")
	state := &memState{}
	lock := &countingLock{}

	build := func(prod string) Authenticator {
		a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
			Context: "acme", Product: prod, ClientID: "cid",
			Store: st, State: state, Lock: lock.acquire,
			Client: srv.Client(), TokenURL: srv.tokenURL(), Allowlist: loopbackAllowed,
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	if got := applyOnce(t, build("jira")); got != "Bearer access-1" {
		t.Fatalf("jira got %q", got)
	}
	// A fresh authenticator for the other product, as a second command in
	// the same run (or the next invocation) would build.
	if got := applyOnce(t, build("confluence")); got != "Bearer access-1" {
		t.Fatalf("confluence got %q, want the token jira's rotation produced", got)
	}
	if n := srv.calls.Load(); n != 1 {
		t.Fatalf("%d token endpoint calls for two products of one grant, want 1: a second redemption of a rotated refresh token is what revokes the grant", n)
	}
	if got, _ := st.Get(oauthKey(store.KindRefresh)); got != "refresh-1" {
		t.Fatalf("the shared key holds %q", got)
	}
	// And there is exactly one grant in the store, not one per product.
	keys, err := st.List("atl:")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if strings.Contains(k, ":jira:") || strings.Contains(k, ":confluence:") {
			t.Fatalf("OAuth credentials must not be product-scoped, found %q", k)
		}
	}
}

// The token exchange puts the client secret and the refresh token in its
// request body, where internal/transport's own check — which only inspects
// requests carrying an Authorization header — cannot see them. Without
// this guard, a token URL pointing anywhere would post them there.
func TestOAuthTokenEndpointHostIsCheckedAgainstTheAllowlist(t *testing.T) {
	srv := newTokenServer(t, "refresh-0")
	st := store.NewFake()
	seedStore(t, st, "acme", "jira", "refresh-0", "s3cr3t-fixture")

	a, err := NewAtlassianOAuth(AtlassianOAuthOptions{
		Context: "acme", Product: "jira", ClientID: "cid",
		Store: st, State: &memState{}, Lock: (&countingLock{}).acquire,
		Client: srv.Client(), TokenURL: srv.tokenURL(),
		// No allowlist: the shipped default, i.e. the fixed host list,
		// which does not include this test server.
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
