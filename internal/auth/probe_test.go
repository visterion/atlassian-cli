package auth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

func TestProbeBothBasesFailIsAuthErrorNotClassification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	_, err := probeAgainst(context.Background(), srv.Client(), product.Jira,
		[]candidate{{product.KindClassicToken, srv.URL}, {product.KindScopedToken, srv.URL}},
		NewAPIToken("a@b.c", "tok"))
	if err == nil {
		t.Fatal("both bases failing must be an auth error, never a classification")
	}
	if exitcode.From(err) != exitcode.Auth {
		t.Fatalf("exit code = %d, want 4", exitcode.From(err))
	}
}

func TestProbe403IsAuthWithDistinctMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	_, err := probeAgainst(context.Background(), srv.Client(), product.Jira,
		[]candidate{{product.KindClassicToken, srv.URL}}, NewAPIToken("a@b.c", "tok"))
	if exitcode.From(err) != exitcode.Auth {
		t.Fatalf("exit code = %d, want 4", exitcode.From(err))
	}
	if !strings.Contains(err.Error(), "scope") {
		t.Fatalf("a 403 must mention scopes, not just say invalid: %v", err)
	}
}

// TestProbeConnectivityFailureIsNotAuthError guards C-1: c.Do failing before
// any HTTP response is received (here: connection refused on a closed port)
// must never be reported as exitcode.Auth. Nothing was learned about the
// credential -- a typo'd site host or a proxy outage must not tell the user
// their credential is invalid.
func TestProbeConnectivityFailureIsNotAuthError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens on addr now: connections are refused

	_, err = probeAgainst(context.Background(), http.DefaultClient, product.Jira,
		[]candidate{{product.KindClassicToken, "http://" + addr}}, NewAPIToken("a@b.c", "tok"))
	if err == nil {
		t.Fatal("expected an error dialing a closed port")
	}
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (connectivity failure, not an authentication verdict)", exitcode.From(err), exitcode.Error)
	}
}

func TestProbeFirst2xxWins(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer good.Close()

	kind, err := probeAgainst(context.Background(), good.Client(), product.Jira,
		[]candidate{{product.KindClassicToken, bad.URL}, {product.KindScopedToken, good.URL}},
		NewAPIToken("a@b.c", "tok"))
	if err != nil {
		t.Fatal(err)
	}
	if kind != product.KindScopedToken {
		t.Fatalf("kind = %q, want scoped-token", kind)
	}
}

func TestProbeRejectsBitbucket(t *testing.T) {
	// Bitbucket has a single base URL regardless of token kind (see
	// product.BaseURL), so there is nothing to classify; a caller that lands
	// here for Bitbucket has a bug, not an ambiguous credential. The guard
	// must reject before ever attempting a network call, so it reports a
	// plain usage error (exitcode.Error), distinct from the auth error
	// (exitcode.Auth) that probeAgainst reports on a failed network probe --
	// that distinction is what makes this test fail if the guard is removed,
	// since Bitbucket's fixed real base URL is unreachable in this sandbox
	// and a removed guard would surface as an Auth error instead.
	_, err := Probe(context.Background(), http.DefaultClient, product.Bitbucket, "acme.atlassian.net", "cid", NewAPIToken("a@b.c", "tok"))
	if err == nil {
		t.Fatal("probing bitbucket must be rejected, not silently attempted")
	}
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (plain usage error, not an auth failure)", exitcode.From(err), exitcode.Error)
	}
}

func TestProbeRejectsNonAPITokenAuthenticator(t *testing.T) {
	// The probe exists only to disambiguate the two api-token shapes; an
	// OAuth authenticator already knows its own kind and must not be probed.
	// The candidate server answers 200 to every request: if the guard were
	// removed, probeAgainst would happily classify against it and return a
	// nil error, so this test would fail without the guard rather than
	// merely getting a differently-shaped error.
	// BaseURL always prepends "https://", so the fake server must speak TLS
	// with a certificate srv.Client() trusts.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	_, err := Probe(context.Background(), srv.Client(), product.Jira, host, "cid", oauthStub{})
	if err == nil {
		t.Fatal("probing a non-api-token authenticator must be rejected")
	}
	if exitcode.From(err) != exitcode.Error {
		t.Fatalf("exit code = %d, want %d (plain usage error, not an auth failure)", exitcode.From(err), exitcode.Error)
	}
}

type oauthStub struct{}

func (oauthStub) Apply(*http.Request) error { return nil }
func (oauthStub) Kind() string              { return "atlassian-oauth" }

// TestProbeAcceptsExecSourcedAPIToken is C-1's regression test, against the
// real Probe (not a substitute): a credential_exec-sourced api-token
// context — the spec's own §4.2 flagship example, a hand-written Vault
// config with no recorded token_base — must reach the probe exactly like a
// store-backed api-token credential does. Before Kind()/Source() were
// split, an exec authenticator's Kind() always returned "exec", and Probe
// rejected it outright ("probe only applies to api-token credentials, got
// \"exec\""), so this exact context could never complete a single request.
func TestProbeAcceptsExecSourcedAPIToken(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "cred.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'vault-token'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// BaseURL always prepends "https://" for the site candidate, so the
	// fake server must speak TLS with a certificate srv.Client() trusts —
	// same reasoning as TestProbeRejectsNonAPITokenAuthenticator.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	execAuth := NewExec(ExecConfig{Command: script}, ExecBasic, "api-token", "me@example.com", cfgPath, nil)

	kind, err := Probe(context.Background(), srv.Client(), product.Jira, host, "cid", execAuth)

	// What "correct" means here is platform-dependent, and deliberately so:
	// credential_exec is refused outright on Windows until the ACL check of
	// §4.2 P3 exists (see exec_perm_windows.go). Both halves assert that the
	// probe treated this credential as an api-token one rather than
	// rejecting it for its "exec" source — the regression this test exists
	// for — they just differ on what happens next.
	assertExecSourcedProbeOutcome(t, kind, err)
}

// applyFailingAuth is an Authenticator that reports "api-token" (so the
// probe accepts it) but cannot produce a credential, the way a failing
// credential_exec does.
type applyFailingAuth struct{ err error }

func (a applyFailingAuth) Kind() string              { return "api-token" }
func (a applyFailingAuth) Apply(*http.Request) error { return a.err }

// TestProbeKeepsTheExitCodeOfAFailingAuthenticator pins final review X-2.
// probeAgainst used to wrap Apply's error in exitcode.NewError, which
// exitcode.From matches ahead of the inner code. Because cmd.baseKind only
// reaches the probe when products.*.token_base is absent, that made the
// exit code of one and the same command depend on whether an earlier login
// had happened to record the probe's answer in the config: exit 4 with the
// field, exit 1 without it, on identical stderr.
func TestProbeKeepsTheExitCodeOfAFailingAuthenticator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	applyErr := exitcode.NewAuth(errors.New("credential_exec command failed: exit status 7"))
	_, err := probeAgainst(context.Background(), srv.Client(), product.Jira,
		[]candidate{{product.KindClassicToken, srv.URL}}, applyFailingAuth{err: applyErr})
	if got := exitcode.From(err); got != exitcode.Auth {
		t.Fatalf("exit code = %d, want 4: a credential that cannot be produced is an auth failure whether or not token_base happens to be recorded (%v)", got, err)
	}

	// The classification must come from the authenticator, not from a
	// blanket "everything out of the probe is exit 4": a store outage
	// carries exit 1 and has to keep it.
	storeErr := exitcode.NewError(errors.New("keyring is locked"))
	_, err = probeAgainst(context.Background(), srv.Client(), product.Jira,
		[]candidate{{product.KindClassicToken, srv.URL}}, applyFailingAuth{err: storeErr})
	if got := exitcode.From(err); got != exitcode.Error {
		t.Fatalf("exit code = %d, want 1: a store failure is not an authentication verdict (%v)", got, err)
	}
}

// TestProbeAcceptsTheStoreBackedAPITokenAuthenticator is the sibling of
// TestProbeAcceptsExecSourcedAPIToken for the ordinary case, and it is the
// one that pins final review X-6. Probe's guard used to compare a raw
// literal against another raw literal (`a.Kind() != "api-token"` against
// apiToken.Kind's own `return "api-token"`), so changing either spelling
// would have stopped the probe running for every API token with nothing
// failing to compile. The only visible symptom would have been requests
// sent to a base the credential does not authenticate against. Both sides
// now read the same exported constant, and this test fails if they ever
// stop agreeing.
func TestProbeAcceptsTheStoreBackedAPITokenAuthenticator(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	a := NewAPIToken("me@example.com", "tok")
	if a.Kind() != KindAPIToken {
		t.Fatalf("the api-token authenticator reports %q, which is not the value Probe dispatches on (%q)", a.Kind(), KindAPIToken)
	}
	kind, err := Probe(context.Background(), srv.Client(), product.Jira, host, "cid", a)
	if err != nil {
		t.Fatalf("Probe rejected the ordinary api-token authenticator: %v", err)
	}
	if kind != product.KindClassicToken {
		t.Fatalf("kind = %q, want classic-token", kind)
	}
}
