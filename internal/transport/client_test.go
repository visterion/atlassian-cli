package transport

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

func TestRedirectDropsAuthorizationOnHostChange(t *testing.T) {
	var gotAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer src.Close()

	c := New(Options{Allowlist: allowAll{}, Timeout: 5 * time.Second})
	req, _ := http.NewRequest("GET", src.URL, nil)
	req.Header.Set("Authorization", "Basic secret")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotAuth != "" {
		t.Fatalf("Authorization header survived a host change: %q", gotAuth)
	}
}

func TestUnauthenticatedRequestFollowsNoRedirect(t *testing.T) {
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://id.atlassian.com/login", http.StatusFound)
	}))
	defer src.Close()

	c := New(Options{Allowlist: allowAll{}, Timeout: 5 * time.Second})
	req, _ := http.NewRequest("GET", src.URL, nil) // no Authorization header
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect was followed; got status %d, want 302", resp.StatusCode)
	}
}

type allowAll struct{}

func (allowAll) Allows(string) bool { return true }

type denyAll struct{}

func (denyAll) Allows(string) bool { return false }

// TestInitialRequestHostMustBeAllowlisted guards C-1: New() previously never
// checked the host of the very first request at all, only redirect targets.
// A credentialed request to a host the allowlist denies must fail before it
// is ever sent, with no redirect involved.
func TestInitialRequestHostMustBeAllowlisted(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	c := New(Options{Allowlist: denyAll{}, Timeout: 5 * time.Second})
	req, _ := http.NewRequest("GET", target.URL, nil)
	req.Header.Set("Authorization", "Basic secret")
	if _, err := c.Do(req); err == nil {
		t.Fatal("expected an error: the initial request's host was never checked against the allowlist")
	}
}

// TestNilAllowlistFailsClosedInsteadOfPanicking guards C-1: New(Options{})
// (no Allowlist set) must not panic on the first credentialed request; it
// must fail closed.
func TestNilAllowlistFailsClosedInsteadOfPanicking(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	c := New(Options{Timeout: 5 * time.Second}) // no Allowlist
	req, _ := http.NewRequest("GET", target.URL, nil)
	req.Header.Set("Authorization", "Basic secret")
	if _, err := c.Do(req); err == nil {
		t.Fatal("expected an error: a nil Allowlist must fail closed, not allow everything")
	}
}

// TestUnauthenticatedRequestReachesAnyHost documents the flip side of the
// above: hostCheckingTransport only checks hosts for requests carrying an
// Authorization header, so an unauthenticated request to a denied host still
// reaches the server. This is what allows media/download redirects, which
// have already had their credential stripped, to be followed at all.
func TestUnauthenticatedRequestReachesAnyHost(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	c := New(Options{Allowlist: denyAll{}, Timeout: 5 * time.Second})
	req, _ := http.NewRequest("GET", target.URL, nil) // no Authorization header
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unauthenticated request to a denied host should still reach it: status %d", resp.StatusCode)
	}
}

// --- hostCheckingTransport, unit-tested directly ---
//
// httptest servers all listen on 127.0.0.1, so an httptest-only test cannot
// give a "src" and "target" server distinguishable hostnames to prove the
// allowlist is actually consulted per-host. These tests exercise
// hostCheckingTransport.RoundTrip directly instead.

type fakeRoundTripper struct {
	called bool
}

func (f *fakeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	f.called = true
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestHostCheckingTransportBlocksCredentialedRequestToDisallowedHost(t *testing.T) {
	base := &fakeRoundTripper{}
	rt := &hostCheckingTransport{base: base, allowlist: denyAll{}}
	req, _ := http.NewRequest("GET", "https://evil.example.com/", nil)
	req.Header.Set("Authorization", "Basic secret")

	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("expected an error for a disallowed host")
	}
	if base.called {
		t.Fatal("the underlying transport must not be reached when the host is disallowed")
	}
}

func TestHostCheckingTransportAllowsUnauthenticatedRequestToAnyHost(t *testing.T) {
	base := &fakeRoundTripper{}
	rt := &hostCheckingTransport{base: base, allowlist: denyAll{}}
	req, _ := http.NewRequest("GET", "https://cdn.example.com/asset", nil) // no Authorization

	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unauthenticated request should reach the base transport: %v", err)
	}
	if !base.called {
		t.Fatal("expected the base transport to be invoked")
	}
}

func TestHostCheckingTransportAllowsCredentialedRequestToAllowedHost(t *testing.T) {
	base := &fakeRoundTripper{}
	rt := &hostCheckingTransport{base: base, allowlist: allowAll{}}
	req, _ := http.NewRequest("GET", "https://api.atlassian.com/", nil)
	req.Header.Set("Authorization", "Basic secret")

	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("credentialed request to an allowed host should succeed: %v", err)
	}
	if !base.called {
		t.Fatal("expected the base transport to be invoked")
	}
}

// --- checkRedirect, unit-tested directly ---

func TestCheckRedirectDropsAuthorizationOnHostChange(t *testing.T) {
	prev, _ := http.NewRequest("GET", "https://acme.atlassian.net/rest/api", nil)
	prev.Header.Set("Authorization", "Basic secret")
	next, _ := http.NewRequest("GET", "https://media.example.com/file", nil)
	next.Header.Set("Authorization", "Basic secret")

	if err := checkRedirect(next, []*http.Request{prev}); err != nil {
		t.Fatalf("cross-host redirect to an ordinary host should be followed: %v", err)
	}
	if next.Header.Get("Authorization") != "" {
		t.Fatal("Authorization must be dropped on a cross-host redirect")
	}
}

func TestCheckRedirectToIDAtlassianComYieldsAuthError(t *testing.T) {
	prev, _ := http.NewRequest("GET", "https://acme.atlassian.net/rest/api", nil)
	prev.Header.Set("Authorization", "Basic secret")
	next, _ := http.NewRequest("GET", "https://id.atlassian.com/login", nil)

	err := checkRedirect(next, []*http.Request{prev})
	if err == nil {
		t.Fatal("expected an authentication error")
	}
	var exitErr *exitcode.Err
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *exitcode.Err in the error chain, got %v (%T)", err, err)
	}
	if exitErr.Code != exitcode.Auth {
		t.Fatalf("code = %v, want Auth (exit 4)", exitErr.Code)
	}
}

// countingAllowlist records how often it was consulted, which is what makes
// the retry/host-check nesting observable at all.
type countingAllowlist struct {
	allow bool
	calls int
}

func (c *countingAllowlist) Allows(string) bool {
	c.calls++
	return c.allow
}

// TestEveryRetryAttemptIsHostCheckedAgain pins the nesting order New builds:
// retry outside, host check inside, so a retried attempt is checked again
// rather than inheriting the first attempt's verdict.
//
// client.go used to claim the two orders were "not distinguishable by test
// today". They are: retryTransport re-enters its base transport once per
// attempt, so a *counting* allowlist sees one check per attempt as shipped,
// and exactly one check for the whole request if the layers were swapped.
// The URL staying the same is why a stateless allowlist gives the same
// verdict every time -- not a reason the calls are invisible.
func TestEveryRetryAttemptIsHostCheckedAgain(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	allowlist := &countingAllowlist{allow: true}
	client := New(Options{Allowlist: allowlist})
	rt := retryLayer(client.Transport)
	if rt == nil {
		t.Fatalf("New's transport %T contains no retry layer at all", client.Transport)
	}
	rt.sleep = func(context.Context, time.Duration) error { return nil } // no real backoff
	rt.jitter = func(d time.Duration) time.Duration { return d }
	rt.warnf = func(string, ...any) {}

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Basic dXNlcjp0b2tlbg==")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if hits < 2 {
		t.Fatalf("the server was hit %d time(s); this fixture must retry for the nesting to be observable", hits)
	}
	if allowlist.calls != hits {
		t.Fatalf("allowlist consulted %d time(s) for %d attempt(s): a retried attempt must be host-checked again, not inherit the first attempt's verdict", allowlist.calls, hits)
	}
}

// retryLayer finds the retry transport wherever it sits in the stack, so
// the test above measures the *number of host checks* under either nesting
// instead of failing on a type assertion -- the count is the evidence.
func retryLayer(rt http.RoundTripper) *retryTransport {
	switch v := rt.(type) {
	case *retryTransport:
		return v
	case *hostCheckingTransport:
		return retryLayer(v.base)
	}
	return nil
}
