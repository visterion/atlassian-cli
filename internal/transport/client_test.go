package transport

import (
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
