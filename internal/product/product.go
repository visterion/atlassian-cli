// Package product resolves per-product base URLs, probe endpoints and cloud
// id lookup for Jira, Confluence and Bitbucket Cloud.
package product

import (
	"fmt"
	"strings"
)

type Product string

const (
	Jira       Product = "jira"
	Confluence Product = "confluence"
	Bitbucket  Product = "bitbucket"
)

type CredentialKind string

const (
	KindClassicToken   CredentialKind = "classic-token"
	KindScopedToken    CredentialKind = "scoped-token"
	KindAtlassianOAuth CredentialKind = "atlassian-oauth"
	KindBitbucketOAuth CredentialKind = "bitbucket-oauth"
)

// BaseURL returns origin plus an optional gateway prefix and never an API path.
// Callers always pass the full product path, so finalURL = base + path holds
// without exception (spec §2.2). Resolving a root-absolute reference against a
// prefixed base with RFC 3986 semantics would drop /ex/{product}/{cloudId};
// that is why joining is plain concatenation everywhere.
func BaseURL(p Product, kind CredentialKind, site, cloudID string) (string, error) {
	if p == Bitbucket {
		switch kind {
		case KindScopedToken, KindClassicToken, KindBitbucketOAuth:
			return "https://api.bitbucket.org", nil
		default:
			// Bitbucket OAuth is a separate system with its own consumers and
			// endpoints; a 3LO bearer token does not authenticate against
			// api.bitbucket.org. Rejecting it here is intentional.
			return "", fmt.Errorf("bitbucket does not accept %s: Bitbucket OAuth uses its own consumers and endpoints, separate from Atlassian 3LO", kind)
		}
	}
	switch kind {
	case KindClassicToken:
		if site == "" {
			return "", fmt.Errorf("%s with a classic API token needs a site host", p)
		}
		if err := validateSite(site); err != nil {
			return "", err
		}
		return "https://" + site, nil
	case KindScopedToken, KindAtlassianOAuth:
		// V-0: it is unverified whether a scoped API token also works against
		// the site URL (https://{site}) rather than only the gateway. If it
		// does, the two-candidate probe in internal/auth/probe.go always
		// answers "classic" and this gateway branch (plus the probe itself)
		// could be deleted. See internal/auth/probe_integration_test.go.
		if cloudID == "" {
			return "", fmt.Errorf("%s with %s needs a cloud id; run atl context refresh-cloudid", p, kind)
		}
		if err := validateCloudID(cloudID); err != nil {
			return "", err
		}
		return "https://api.atlassian.com/ex/" + string(p) + "/" + cloudID, nil
	}
	return "", fmt.Errorf("unsupported credential kind %q for %s", kind, p)
}

// validateSite rejects anything that is not a bare host. site is
// concatenated directly onto "https://" (see BaseURL's doc comment), so a
// caller-supplied scheme would double up ("https://https://acme...") and a
// path or trailing slash would silently become part of every request's
// origin instead of being rejected up front.
func validateSite(site string) error {
	if strings.Contains(site, "://") {
		return fmt.Errorf("site %q must be a bare host, not a URL: drop the scheme", site)
	}
	if strings.ContainsRune(site, '/') {
		return fmt.Errorf("site %q must be a bare host without a path or trailing slash", site)
	}
	return nil
}

// validateCloudID rejects a cloud id containing a path separator. cloudID is
// concatenated directly into the gateway URL (see BaseURL's doc comment), so
// an unvalidated "/" would silently inject extra path segments into every
// request built from the resulting base.
func validateCloudID(cloudID string) error {
	if strings.ContainsRune(cloudID, '/') {
		return fmt.Errorf("cloud id %q must not contain a path separator", cloudID)
	}
	return nil
}

// ProbePath is the endpoint used to classify a credential. Each product is
// probed against its own endpoint: a token scoped to read:page:confluence
// would get a 403 on the Jira path and be misread as invalid (spec §4.3).
func ProbePath(p Product) string {
	switch p {
	case Jira:
		return "/rest/api/3/myself"
	case Confluence:
		return "/wiki/api/v2/spaces?limit=1"
	default:
		return "" // Bitbucket: same base for both token kinds, nothing to classify
	}
}
