package auth

import (
	"context"
	"fmt"
	"net/http"

	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/product"
)

// candidate pairs a base URL under test with the CredentialKind that base
// implies if the probe against it succeeds.
type candidate struct {
	Kind product.CredentialKind
	Base string
}

// Probe classifies an api-token credential as classic or scoped by probing
// each product's own endpoint (spec §4.3). It exists because a bare API token
// looks identical whether it is a classic (unscoped) token, valid against the
// site URL, or a scoped token, valid only against the api.atlassian.com
// gateway -- there is no other way to tell them apart up front.
//
// V-0 (blocking, spec §9): it is unverified whether a scoped token also works
// against the site URL. If it does, the classic candidate always wins first
// and this whole two-candidate probe could be replaced by a single request.
// See probe_integration_test.go for the command that would settle this.
//
// Bitbucket is never probed: it has only one base URL regardless of token
// kind (see product.BaseURL), so there is nothing to classify, and a
// Bitbucket-only context has no site host to build a classic candidate from
// in the first place.
func Probe(ctx context.Context, c *http.Client, p product.Product, site, cloudID string, a Authenticator) (product.CredentialKind, error) {
	if p == product.Bitbucket {
		return "", exitcode.NewError(fmt.Errorf("bitbucket credentials are never probed: bitbucket has a single base URL regardless of token kind"))
	}
	if a.Kind() != KindAPIToken {
		// OAuth credentials already know their own kind; the probe exists
		// solely to disambiguate the two api-token shapes.
		return "", exitcode.NewError(fmt.Errorf("probe only applies to api-token credentials, got %q", a.Kind()))
	}

	var candidates []candidate
	if site != "" {
		if base, err := product.BaseURL(p, product.KindClassicToken, site, cloudID); err == nil {
			candidates = append(candidates, candidate{product.KindClassicToken, base})
		}
	}
	if cloudID != "" {
		if base, err := product.BaseURL(p, product.KindScopedToken, site, cloudID); err == nil {
			candidates = append(candidates, candidate{product.KindScopedToken, base})
		}
	}
	if len(candidates) == 0 {
		return "", exitcode.NewError(fmt.Errorf("%s: cannot probe without a site host or a cloud id", p))
	}
	return probeAgainst(ctx, c, p, candidates, a)
}

// probeAgainst runs the ordered candidate list against p's own ProbePath.
// The first 2xx response wins. If every candidate fails, that is an
// authentication error -- nothing is classified and nothing is persisted
// (spec §4.3). A 403 gets its own message naming scopes, distinguishable
// from an outright invalid credential.
func probeAgainst(ctx context.Context, c *http.Client, p product.Product, candidates []candidate, a Authenticator) (product.CredentialKind, error) {
	if len(candidates) == 0 {
		// Guards against formatting a nil lastErr below (M-3); also protects
		// probeAgainst if it is ever called directly (it is unexported, but
		// its only caller today is Probe, which already guarantees a
		// non-empty list).
		return "", exitcode.NewError(fmt.Errorf("%s: no candidate base to probe", p))
	}

	path := product.ProbePath(p)

	sawForbidden := false
	// responded tracks whether ANY candidate returned an HTTP response at
	// all. c.Do failing (DNS failure, connection refused, TLS error, context
	// timeout) means nothing was learned about the credential -- that is a
	// connectivity problem, not an authentication failure, and must not be
	// reported as exit 4 (C-1). Only a received HTTP response that rejects
	// the credential can justify exitcode.Auth.
	responded := false
	var lastErr error

	for _, cand := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cand.Base+path, nil)
		if err != nil {
			return "", exitcode.NewError(err)
		}
		if err := a.Apply(req); err != nil {
			// Returned untouched, like every other Apply call site (final
			// review X-2). Apply's failures are already classified, and
			// wrapping them in exitcode.NewError puts an outer *exitcode.Err
			// in front of the inner code, which exitcode.From matches first.
			// The probe is only reached when products.*.token_base is absent
			// (cmd.baseKind), so the wrap made the *same command* answer 4 or
			// 1 on the same failing credential depending on whether an
			// earlier login happened to record the probe's answer. Nothing
			// about a rejected credential changes with a cached config field.
			return "", err
		}
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		responded = true
		// The status code above is already read off resp; a Close error on
		// an HTTP response body being discarded has nothing left to affect
		// (spec's probe reads no body, just the status).
		resp.Body.Close() // #nosec G104 -- response body already fully handled via status code, nothing left to lose on a Close error

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return cand.Kind, nil
		}
		if resp.StatusCode == http.StatusForbidden {
			sawForbidden = true
		}
		lastErr = fmt.Errorf("%s answered %d", cand.Base+path, resp.StatusCode)
	}

	if sawForbidden {
		return "", exitcode.NewAuth(fmt.Errorf("%s: credential accepted but rejected with 403 on %s -- check the API token's scopes", p, path))
	}
	if !responded {
		// No candidate ever produced an HTTP response: this is a
		// connectivity problem (typo'd site host, proxy, DNS, network down),
		// never an authentication verdict (C-1).
		return "", exitcode.NewError(fmt.Errorf("%s: could not reach any candidate base to probe the credential: %w", p, lastErr))
	}
	return "", exitcode.NewAuth(fmt.Errorf("%s: credential rejected against every candidate base: %w", p, lastErr))
}
