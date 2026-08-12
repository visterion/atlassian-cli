package transport

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"time"

	"github.com/visterion/atlassian-cli/internal/exitcode"
)

// HostChecker is satisfied by Allowlist; the indirection keeps tests honest.
type HostChecker interface {
	Allows(host string) bool
}

type Options struct {
	Allowlist HostChecker
	Timeout   time.Duration
}

// denyAllHosts is the fail-closed default used when Options.Allowlist is
// nil. A caller that forgets to configure an allowlist must not end up with
// unrestricted access -- and must not panic either, which a bare nil
// HostChecker would do on the first credentialed request (C-1).
type denyAllHosts struct{}

func (denyAllHosts) Allows(string) bool { return false }

// hostCheckingTransport refuses to send a request carrying an Authorization
// header to a host the allowlist does not recognise. It runs on every
// RoundTrip call -- including the very first request, which CheckRedirect
// never sees -- so the allowlist cannot be bypassed simply by not being
// redirected (C-1). Requests without an Authorization header are never
// checked: nothing sensitive travels with them, which is what lets
// unauthenticated cross-host redirects (media/download hosts) work at all.
type hostCheckingTransport struct {
	base      http.RoundTripper
	allowlist HostChecker
}

func (t *hostCheckingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") != "" && !t.allowlist.Allows(req.URL.Hostname()) {
		return nil, fmt.Errorf("refusing to send credentials to %q: host is not on the allowlist", req.URL.Hostname())
	}
	return t.base.RoundTrip(req)
}

// New builds the single HTTP client every request in atl goes through
// (spec §4.1 invariant). All hardening lives here so it exists exactly once.
func New(opts Options) *http.Client {
	if opts.Timeout == 0 {
		opts.Timeout = 30 * time.Second
	}
	allowlist := opts.Allowlist
	if allowlist == nil {
		allowlist = denyAllHosts{}
	}

	// Clone http.DefaultTransport rather than building one from scratch:
	// starting bare loses Proxy (HTTPS_PROXY support, essential for
	// enterprise networks -- exactly the custom-domain audience), DialContext,
	// IdleConnTimeout, ExpectContinueTimeout and ForceAttemptHTTP2 (I-2). Only
	// the fields atl actually needs to override are set explicitly.
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	base.MaxIdleConnsPerHost = 4
	// The connect timeout comes from the cloned DialContext; this adds a
	// response timeout so a server that accepts the connection but never
	// answers cannot hang the request until the overall client Timeout.
	base.ResponseHeaderTimeout = 15 * time.Second

	// Retry wraps the host check rather than replacing it: both layers are
	// on the single path to the network (spec §4.1 invariant, §4.5 Retry and
	// Rate-Limit). The nesting order is retry-outside on purpose -- a retried
	// attempt is then host-checked again instead of inheriting the first
	// attempt's verdict -- and the order is pinned, not merely intended:
	// retryTransport re-enters its base once per attempt, so a counting
	// HostChecker sees one check per attempt here and exactly one check for
	// the whole request if the layers were swapped (4 vs 1 on the retry
	// budget). TestEveryRetryAttemptIsHostCheckedAgain measures it. An
	// earlier version of this comment claimed the two orders were "not
	// distinguishable by test today"; that confused "the verdict is the
	// same every time" (true -- the URL does not change and the allowlist
	// is stateless) with "the check is invisible" (false).
	return &http.Client{
		Timeout:       opts.Timeout,
		Transport:     newRetryTransport(&hostCheckingTransport{base: base, allowlist: allowlist}),
		CheckRedirect: checkRedirect,
	}
}

// idAtlassianHost is deliberately absent from fixedHosts in allowlist.go: a
// redirect there means "not signed in", which must surface as an
// authentication error rather than be followed (spec §4.2, §4.5).
const idAtlassianHost = "id.atlassian.com"

// checkRedirect implements atl's redirect policy. It is a package-level
// function (not a closure over Options) so it can be unit-tested directly,
// without needing distinguishable real hosts to exercise (client_test.go).
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("too many redirects")
	}
	prev := via[len(via)-1]

	// An unauthenticated request never follows a redirect. Otherwise the
	// "drop the header" exception below would be trivially satisfied and
	// the tenant_info probe would land on the id.atlassian.com login page
	// instead of raising its own error (spec §4.2, §4.5).
	if prev.Header.Get("Authorization") == "" {
		return http.ErrUseLastResponse
	}

	if normalizeHost(req.URL.Hostname()) == idAtlassianHost {
		// See idAtlassianHost: this must surface as an auth error, not be
		// silently followed with the credential stripped like an ordinary
		// cross-host redirect below (C-1).
		return exitcode.NewAuth(fmt.Errorf("redirected to sign-in at %s: not authenticated", req.URL.Host))
	}

	if req.URL.Host != prev.URL.Host {
		// Cross-host: the credential must never travel to the new host.
		// Once dropped, the new host does not need to be on the allowlist --
		// that is what lets media/download redirects work (spec §4.5, V-4).
		req.Header.Del("Authorization")
		return nil
	}

	// Same host: the credential stays attached to the redirected request, so
	// it is re-checked against the allowlist by hostCheckingTransport when
	// that request is actually sent (this also covers the very first
	// request, which never passes through CheckRedirect at all).
	return nil
}
