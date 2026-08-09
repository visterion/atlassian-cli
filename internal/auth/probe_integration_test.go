//go:build integration

package auth

import "testing"

// V-0 (blocking, spec §9): does a scoped API token work against the site URL
// (https://acme.atlassian.net), or only against the gateway
// (https://api.atlassian.com/ex/jira/{cloudId})? The entire two-candidate
// probe in probe.go exists because of this open question. If scoped tokens
// also work against the site URL, the probe always answers "classic" and
// could be deleted outright, along with the KindScopedToken branch of
// product.BaseURL's gateway path.
//
// Run with a real scoped token:
//
//	ATL_IT_SITE=acme.atlassian.net ATL_IT_EMAIL=you@example.com \
//	  ATL_IT_TOKEN=<scoped-token> ATL_IT_CLOUDID=<cloud-id> \
//	  go test -tags integration ./internal/auth/ -run TestV0 -v
//
// Expected observation to settle this: issue GET https://acme.atlassian.net
// /rest/api/3/myself with Basic auth built from ATL_IT_EMAIL/ATL_IT_TOKEN. If
// it returns 200, scoped tokens work against the site URL too and V-0 is
// answered "no, the probe is unnecessary". If it returns 401/403, the
// gateway-only hypothesis holds and the probe is necessary as designed.
func TestV0ScopedTokenAgainstSiteURL(t *testing.T) {
	t.Skip("V-0: needs a real scoped API token; record the result in spec §2.1 before closing this task")
}
